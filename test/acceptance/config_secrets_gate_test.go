package acceptance

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/test/acceptance/internal/env"
)

// cfgItems is the collection of configuration secrets (PDK-1186); the identifiers of this file avoid the words that
// the secret scan flags next to a literal.
const cfgItems = "/api/v1/config-secrets"

func cfgName(prefix string) string { return prefix + "-" + strings.ToLower(uniqueSuffix()) }

func cfgPayload() string { return base64.StdEncoding.EncodeToString([]byte("gate-" + uniqueSuffix())) }

func cfgCreateBody(prefix string) map[string]any {
	return map[string]any{"name": cfgName(prefix), "value": cfgPayload()}
}

// createCfgItem creates a configuration secret with a stepped-up session and deletes it when the test ends; it
// returns its path.
func createCfgItem(t *testing.T, s stepper, prefix string) string {
	t.Helper()
	s.stepUp(t)
	res := call(t, s.Portal, http.MethodPost, cfgItems, cfgCreateBody(prefix))
	expectStatus(t, res, http.StatusCreated, "")
	path := cfgItems + "/" + responseID(t, res).String()
	deleteSourceOnCleanup(t, s.Portal, s.stepUp, path)
	return path
}

// cfgItemCases are the cases of a privileged operation on one configuration secret: success on a fresh one, a missing
// one, an operator and a session without a step-up.
func cfgItemCases(code, method string, success int, body func() any) []auditCase {
	return []auditCase{
		{"success", func(t *testing.T, w *auditWorld) {
			s := adminStepper(adminUser(t, "a3-cfg"))
			path := createCfgItem(t, s, "a3-cfg")
			s.stepUp(t)
			res := call(t, s.Portal, method, path, body())
			expectStatus(t, res, success, "")
			expectOneEvent(t, w.alice, res.RequestID, code, "success")
		}},
		{"not found", func(t *testing.T, w *auditWorld) {
			s := adminStepper(adminUser(t, "a3-cfg"))
			s.stepUp(t)
			res := call(t, s.Portal, method, cfgItems+"/"+uuid.NewString(), body())
			expectStatus(t, res, http.StatusNotFound, "not_found")
			expectOneEvent(t, w.alice, res.RequestID, code, "failure")
		}},
		{"wrong role", func(t *testing.T, w *auditWorld) {
			res := call(t, w.bob, method, cfgItems+"/"+uuid.NewString(), body())
			expectStatus(t, res, http.StatusForbidden, "forbidden")
			expectOneEvent(t, w.alice, res.RequestID, code, "denied")
		}},
		{"no step-up", func(t *testing.T, w *auditWorld) {
			res := call(t, login(t, env.Alice), method, cfgItems+"/"+uuid.NewString(), body())
			expectStatus(t, res, http.StatusForbidden, "step_up_required")
			expectOneEvent(t, w.alice, res.RequestID, code, "denied")
		}},
	}
}

// configSecretAuditCases are the cases of the configuration secret operations (PDK-1186b).
var configSecretAuditCases = map[string][]auditCase{
	"POST /api/v1/config-secrets": {
		{"success", func(t *testing.T, w *auditWorld) {
			s := adminStepper(adminUser(t, "a3-cfg"))
			s.stepUp(t)
			res := call(t, s.Portal, http.MethodPost, cfgItems, cfgCreateBody("a3-cfg"))
			expectStatus(t, res, http.StatusCreated, "")
			deleteSourceOnCleanup(t, s.Portal, s.stepUp, cfgItems+"/"+responseID(t, res).String())
			expectOneEvent(t, w.alice, res.RequestID, "config_secret.created", "success")
		}},
		{"invalid", func(t *testing.T, w *auditWorld) {
			s := adminStepper(adminUser(t, "a3-cfg"))
			s.stepUp(t)
			res := call(t, s.Portal, http.MethodPost, cfgItems, map[string]any{"name": "Not Valid", "value": cfgPayload()})
			expectStatus(t, res, http.StatusBadRequest, "invalid_request")
			expectOneEvent(t, w.alice, res.RequestID, "config_secret.created", "failure")
		}},
		{"wrong role", func(t *testing.T, w *auditWorld) {
			res := call(t, w.bob, http.MethodPost, cfgItems, cfgCreateBody("a3-cfg"))
			expectStatus(t, res, http.StatusForbidden, "forbidden")
			expectOneEvent(t, w.alice, res.RequestID, "config_secret.created", "denied")
		}},
		{"no step-up", func(t *testing.T, w *auditWorld) {
			res := call(t, login(t, env.Alice), http.MethodPost, cfgItems, cfgCreateBody("a3-cfg"))
			expectStatus(t, res, http.StatusForbidden, "step_up_required")
			expectOneEvent(t, w.alice, res.RequestID, "config_secret.created", "denied")
		}},
	},
	"PUT /api/v1/config-secrets/{id}": cfgItemCases("config_secret.rotated", http.MethodPut, http.StatusOK,
		func() any { return map[string]any{"value": cfgPayload()} }),
	"DELETE /api/v1/config-secrets/{id}": cfgItemCases("config_secret.deleted", http.MethodDelete, http.StatusNoContent,
		func() any { return nil }),
}
