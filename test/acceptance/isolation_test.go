package acceptance

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/pkg/mcpcatalog"
	"github.com/phischl/paddock-mdm/test/acceptance/internal/env"
)

// TestOrganizationIsolation is gate A2 (plan M0 §8, AC2): every /api/v1 operation called by an acme admin with
// globex IDs answers 404, and no response ever contains a globex ID — including the audit log and the searches
// and filters of every list (plan M0.2 AC5).
func TestOrganizationIsolation(t *testing.T) {
	doc := loadSpec(t)
	w := &isolationWorld{top: t, alice: login(t, env.Alice), carol: login(t, env.Carol)}
	acme, globex := orgOf(t, w.alice), orgOf(t, w.carol)
	if acme == globex {
		t.Fatal("alice and carol are in the same organization; run `make dev-seed`")
	}
	w.globexIDs = append(w.globexIDs, globex.String(), whoami(t, w.carol).ID)
	w.ownActors = append(w.ownActors, whoami(t, w.alice).ID)
	// Managed files below operator roots need no step-up (ADR 0034 amendment 2026-10-16).
	acmeOperatorRoots(t)
	ensureOperatorRoots(t, w.carol, func() { stepUp(t, w.carol, env.Carol, true) }, gateOperatorRoots...)

	// Globex activity that must stay invisible to acme, including its audit events.
	globexGroup(t, w)
	seedGlobexDevices(t, w)
	seedGlobexIdentity(t, w)
	seedGlobexOwnersAndLogins(t, w)
	seedGlobexHandover(t, w)
	seedGlobexUpstream(t, w)
	seedGlobexChangeSet(t, w)
	seedGlobexRollout(t, w)
	seedGlobexNotification(t, w)
	seedGlobexSoftwareSource(t, w)
	seedGlobexConfigSecret(t, w)
	seedGlobexNetwork(t, w)
	seedGlobexSoftwareCatalog(t, w)
	seedGlobexSoftwareRequest(t, w)
	seedGlobexSoftwarePackage(t, w)
	seedGlobexFinding(t, w)
	seedGlobexConfigStatus(t, w)
	ctx := testContext(t, time.Minute)
	var globexEvents []env.AuditEvent
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(time.Second) {
		// The deadline is checked against the poll's start, as in expectOneEvent (PDK-551, PDK-561).
		polled := time.Now()
		var err error
		if globexEvents, err = w.carol.AuditEvents(ctx, "device_group.created"); err != nil {
			t.Fatal(err)
		}
		if len(globexEvents) > 0 || polled.After(deadline) {
			break
		}
	}
	if len(globexEvents) == 0 {
		t.Fatal("globex has no audit events to hide")
	}
	for _, e := range globexEvents {
		w.globexIDs = append(w.globexIDs, e.EventID)
	}

	// Actions that need a step-up must still answer 404 for globex resources, not step_up_required; the step-up is
	// renewed before each operation when the (development) window runs out.
	var ops []string
	for path, item := range doc.Paths.Map() {
		if !strings.HasPrefix(path, "/api/v1/") {
			continue
		}
		for method := range item.Operations() {
			ops = append(ops, fixtureKey(method, path))
		}
	}
	sort.Strings(ops)
	if len(ops) == 0 {
		t.Fatal("no /api/v1 operations in the contract")
	}
	for _, op := range ops {
		t.Run(op, func(t *testing.T) {
			fx, ok := isolationFixtures[op]
			if !ok {
				t.Fatalf("operation %s has no fixture mapping in isolation_fixtures_test.go", op)
			}
			method := strings.SplitN(op, " ", 2)[0]
			path, body := fx.request(t, w)
			freshStepUp(t, w.alice, env.Alice)
			res := call(t, w.alice, method, path, body)
			if method == http.MethodPost && res.Status == http.StatusCreated {
				removeCreated(t, w.alice, path, res)
			}
			switch fx.kind {
			case isoItem:
				expectStatus(t, res, http.StatusNotFound, "not_found")
			case isoList, isoOwn:
				if res.Status >= 300 {
					t.Fatalf("HTTP %d: %s", res.Status, res.Body)
				}
			case isoOwnRefused:
				if res.Status < 400 || res.Status >= 500 || res.Status == http.StatusNotFound {
					t.Fatalf("HTTP %d, want a refusal of the request's own content: %s", res.Status, res.Body)
				}
				if fx.refusal != "" && res.ProblemCode() != fx.refusal {
					t.Fatalf("problem %q, want %q: %s", res.ProblemCode(), fx.refusal, res.Body)
				}
			}
			checked := res.Body
			if fx.ownAttempts {
				var err error
				if checked, err = withoutOwnFailedAttempts(res.Body, w.ownActors); err != nil {
					t.Fatalf("%v: %s", err, res.Body)
				}
			}
			if leaked := containsAny(checked, w.globexIDs); leaked != "" {
				t.Fatalf("response contains globex ID %s: %s", leaked, checked)
			}
		})
	}

	// AC3 of plan M6c: an acme API token gets 404 for the globex resources of the new endpoint families and sees none
	// of globex in its lists and configuration.
	t.Run("api token", func(t *testing.T) {
		freshStepUp(t, w.alice, env.Alice)
		res := postAPIToken(t, w.alice, apiTokenName("acme isolation"), "org_admin", 2*time.Hour)
		expectStatus(t, res, http.StatusCreated, "")
		removeCreated(t, w.alice, "/api/v1/api-tokens", res)
		var tok apiTokenCreated
		if err := res.JSON(&tok); err != nil {
			t.Fatal(err)
		}
		w.ownActors = append(w.ownActors, tok.Token.ID)
		token := tokenPortal(t, tok.Secret)
		for _, r := range []struct{ method, path string }{
			{http.MethodGet, "/api/v1/api-tokens/" + w.globexAPIToken},
			{http.MethodPost, "/api/v1/api-tokens/" + w.globexAPIToken + "/revoke"},
			{http.MethodGet, "/api/v1/change-sets/" + w.globexChangeSet},
			{http.MethodGet, "/api/v1/device-groups/" + w.globexDeviceGroup},
		} {
			res := call(t, token, r.method, r.path, nil)
			expectStatus(t, res, http.StatusNotFound, "not_found")
		}
		for _, path := range []string{"/api/v1/api-tokens?page_size=100", "/api/v1/change-sets?page_size=100", "/api/v1/config"} {
			res := call(t, token, http.MethodGet, path, nil)
			expectStatus(t, res, http.StatusOK, "")
			if leaked := containsAny(res.Body, w.globexIDs); leaked != "" {
				t.Fatalf("GET %s with an acme token contains globex ID %s", path, leaked)
			}
		}
	})

	// Plan M14 §3.7 item 34: the sweep again as an acme MCP session (bearer = alice's MCP access token, the MCP
	// enabled with changes and alice opted in), and a platform MCP session has no organization.
	t.Run("mcp session", func(t *testing.T) { mcpIsolationSweep(t, w, acme, ops) })
	t.Run("platform mcp session", func(t *testing.T) {
		root := login(t, env.PlatformAdmin)
		restoreMCPState(t, acme)
		putMCPPolicy(t, root, env.PlatformAdmin, "/api/platform/v1/settings/mcp", mcpPolicy(true, true))
		c := newMCPCLI(t)
		c.signIn(t, mcpDevIdentity(t, env.PlatformAdmin, true))
		expectStatus(t, call(t, c.portal(t), http.MethodGet, "/api/v1/devices", nil), http.StatusForbidden, "no_organization")
	})

	// Searches and filters of every list find globex data as carol but never as alice.
	for path := range collectionGETs(doc) {
		if !strings.HasPrefix(path, "/api/v1/") {
			continue
		}
		t.Run("search and filters "+path, func(t *testing.T) {
			queries, ok := listIsolationQueries[path]
			if !ok {
				t.Fatalf("collection GET %s has no entry in listIsolationQueries", path)
			}
			if seed := listSeeds[path]; seed != nil {
				seed(t, w)
			}
			for _, dynamic := range listIsolationDynamicQueries[path] {
				queries = append(queries, dynamic(w))
			}
			resolved, parent := path, listParents[path]
			if parent != nil {
				resolved = pathParam.ReplaceAllString(path, parent(w))
			} else if key, ok := listCatalogParams[path]; ok {
				resolved = pathParam.ReplaceAllString(path, key)
			}
			for _, q := range queries {
				target := resolved + "?" + q.Encode()
				// The audit pipeline is asynchronous: wait until carol sees this run's globex data.
				var res env.Response
				for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(time.Second) {
					var own struct {
						Total int `json:"total"`
					}
					res = call(t, w.carol, http.MethodGet, target, nil)
					expectStatus(t, res, http.StatusOK, "")
					if err := res.JSON(&own); err == nil && own.Total > 0 {
						break
					}
					if time.Now().After(deadline) {
						t.Fatalf("%s finds no globex data as carol, the check would be vacuous: %s", target, res.Body)
					}
				}
				res = call(t, w.alice, http.MethodGet, target, nil)
				if parent != nil {
					// The parent belongs to globex: not found, exactly like a missing parent.
					expectStatus(t, res, http.StatusNotFound, "not_found")
				} else {
					expectStatus(t, res, http.StatusOK, "")
				}
				if leaked := containsAny(res.Body, w.globexIDs); leaked != "" {
					t.Fatalf("%s as alice contains globex ID %s: %s", target, leaked, res.Body)
				}
				if strings.Contains(string(res.Body), "globex") || strings.Contains(string(res.Body), "carol") {
					t.Fatalf("%s as alice contains globex data: %s", target, res.Body)
				}
			}
		})
	}

	// An upstream group without an acme member cannot be imported by acme: not found, like a missing group.
	t.Run("import of a globex-only upstream group", func(t *testing.T) {
		res := call(t, w.alice, http.MethodPost, "/api/v1/user-groups", map[string]string{
			"slug": "acme-iso-" + uniqueSuffix(), "name": "acme-iso import", "upstream_group_id": w.globexUpstream,
		})
		if res.Status == http.StatusCreated {
			removeCreated(t, w.alice, "/api/v1/user-groups", res)
		}
		expectStatus(t, res, http.StatusNotFound, "not_found")
		if leaked := containsAny(res.Body, w.globexIDs); leaked != "" {
			t.Fatalf("response contains globex ID %s: %s", leaked, res.Body)
		}
	})

	// Nothing was changed in globex by the acme calls.
	for _, id := range w.globexGroups {
		res := call(t, w.carol, http.MethodGet, "/api/v1/device-groups/"+id, nil)
		expectStatus(t, res, http.StatusOK, "")
		if strings.Contains(string(res.Body), "taken over by acme") {
			t.Fatalf("globex group %s was modified by acme", id)
		}
	}
	// And the acme audit log as a whole holds no globex event.
	acmeEvents, err := w.alice.AuditEvents(testContext(t, time.Minute), "")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range acmeEvents {
		if leaked := containsAny([]byte(e.EventID+" "+e.CorrelationID), w.globexIDs); leaked != "" {
			t.Fatalf("acme audit log contains globex event %s", leaked)
		}
	}
}

// mcpIsolationSweep runs every /api/v1 operation as alice's MCP session with globex IDs. An operation the session is
// offered (GET /api/v1/mcp/access) runs with the portal sweep's fixture and must answer like it: 404 for a globex item,
// success for acme's own data; a refused step-up (403 step_up_required) also passes, since an MCP session never has
// one. Every other operation must be refused (any non-2xx) except the bootstrap operations, which answer. No answer
// may contain a globex ID.
func mcpIsolationSweep(t *testing.T, w *isolationWorld, acme uuid.UUID, ops []string) {
	restoreMCPState(t, acme, whoami(t, w.alice).ID)
	putMCPPolicy(t, w.alice, env.Alice, "/api/v1/settings/mcp", mcpPolicy(true, true))
	freshStepUp(t, w.alice, env.Alice)
	expectStatus(t, call(t, w.alice, http.MethodPost, "/api/v1/me/mcp-write/enable", nil), http.StatusOK, "")
	c := newMCPCLI(t)
	c.signIn(t, mcpDevIdentity(t, env.Alice, false))
	mp := c.portal(t)

	res := call(t, mp, http.MethodGet, "/api/v1/mcp/access", nil)
	expectStatus(t, res, http.StatusOK, "")
	var access struct {
		Channel           string   `json:"channel"`
		WriteEffective    bool     `json:"write_effective"`
		AllowedOperations []string `json:"allowed_operations"`
	}
	if err := res.JSON(&access); err != nil || access.Channel != "mcp" || !access.WriteEffective {
		t.Fatalf("MCP access of alice's session: %s (%v)", res.Body, err)
	}
	offered := map[string]bool{}
	for _, name := range access.AllowedOperations {
		if tool, ok := mcpcatalog.ByName(name); ok {
			offered[tool.Pattern] = true
		}
	}
	if len(offered) == 0 {
		t.Fatal("alice's MCP session is offered no tool; the sweep would be vacuous")
	}

	for _, op := range ops {
		t.Run(op, func(t *testing.T) {
			method, path, _ := strings.Cut(op, " ")
			var res env.Response
			ownAttempts := false
			if offered[op] {
				fx, ok := isolationFixtures[op]
				if !ok {
					t.Fatalf("operation %s has no fixture mapping in isolation_fixtures_test.go", op)
				}
				target, body := fx.request(t, w)
				res = mcpCallRetrying(t, mp, method, target, body)
				if method == http.MethodPost && res.Status == http.StatusCreated {
					removeCreated(t, w.alice, target, res)
				}
				stepUpRefused := res.Status == http.StatusForbidden && res.ProblemCode() == "step_up_required"
				switch {
				case stepUpRefused:
				case fx.kind == isoItem:
					expectStatus(t, res, http.StatusNotFound, "not_found")
				case res.Status >= 300:
					t.Fatalf("HTTP %d: %s", res.Status, res.Body)
				}
				ownAttempts = fx.ownAttempts
			} else {
				var body any
				if method != http.MethodGet {
					body = map[string]any{}
				}
				res = mcpCallRetrying(t, mp, method, pathParam.ReplaceAllString(path, w.globexDevice), body)
				if tool, ok := mcpcatalog.ByPattern(op); ok && tool.Bootstrap {
					expectStatus(t, res, http.StatusOK, "")
				} else if res.Status < 300 {
					t.Fatalf("an operation the MCP session is not offered answered HTTP %d: %s", res.Status, res.Body)
				}
			}
			checked := res.Body
			if ownAttempts && res.Status < 300 {
				var err error
				if checked, err = withoutOwnFailedAttempts(res.Body, w.ownActors); err != nil {
					t.Fatalf("%v: %s", err, res.Body)
				}
			}
			if leaked := containsAny(checked, w.globexIDs); leaked != "" {
				t.Fatalf("response contains globex ID %s: %s", leaked, checked)
			}
		})
	}
}

// withoutOwnFailedAttempts returns the items of an audit-event list page without the failed or denied attempts of the
// gate's own acme actors (administrator accounts and API tokens, by actor id: alice in the portal and MCP sweeps, the
// isolation API token). Such an event is acme's own record of a request the gate made with a globex ID it supplied
// itself (exactly one audit event per attempt, also for the 404 of an item check); the ID in its target is not a
// leak, and whether it lands on the first page depends only on ordering. Everything else stays in the leak check:
// events of any other actor (a globex event is never the gate's) and successful events of the gate's actors (a success
// naming a globex object means acme acted on it). TestWithoutOwnFailedAttempts proves both.
func withoutOwnFailedAttempts(body []byte, ownActors []string) ([]byte, error) {
	var page struct {
		Items  []json.RawMessage `json:"items"`
		Events []struct {
			Event json.RawMessage `json:"event"`
		} `json:"events"`
	}
	if err := json.Unmarshal(body, &page); err != nil {
		return nil, fmt.Errorf("audit-event list: %w", err)
	}
	// The SIEM feed wraps each event with its commit_seq.
	if page.Events != nil && page.Items == nil {
		page.Items = []json.RawMessage{}
	}
	for _, e := range page.Events {
		page.Items = append(page.Items, e.Event)
	}
	if page.Items == nil {
		return nil, fmt.Errorf("audit-event list without items")
	}
	kept := make([]json.RawMessage, 0, len(page.Items))
	for _, raw := range page.Items {
		var e env.AuditEvent
		if err := json.Unmarshal(raw, &e); err != nil {
			return nil, fmt.Errorf("audit event: %w", err)
		}
		own := (e.Actor.Type == "admin" || e.Actor.Type == "api_token") && e.Actor.ID != "" && slices.Contains(ownActors, e.Actor.ID)
		if own && (e.Outcome == "failure" || e.Outcome == "denied") {
			continue
		}
		kept = append(kept, raw)
	}
	out, err := json.Marshal(kept)
	if err != nil {
		return nil, fmt.Errorf("audit-event list: %w", err)
	}
	return out, nil
}

// TestWithoutOwnFailedAttempts shows that the audit-log leak check still catches a real leak: only the failed or denied
// attempts of the gate's own actors (by id) are left out, never a globex event or a successful acme event naming a globex object.
func TestWithoutOwnFailedAttempts(t *testing.T) {
	const (
		globexID   = "01a12aac-2a8f-71b9-a11b-ca3a8c07bf67"
		alice      = "0b1e7d6c-1a2b-4c3d-8e9f-a0b1c2d3e4f5"
		sweepActor = "5d4c3b2a-1f0e-4d9c-8b7a-6f5e4d3c2b1a"
		dave       = "9a8b7c6d-5e4f-4a3b-9c2d-1e0f9a8b7c6d"
		other      = "7e6d5c4b-3a29-4180-9f8e-7d6c5b4a3928"
	)
	own := []string{alice, sweepActor}
	event := func(actorType, id, outcome string) string {
		return `{"actor":{"type":"` + actorType + `","id":"` + id + `","display":"x"},"code":"managed_file.deleted",` +
			`"outcome":"` + outcome + `","params":{},"target":{"type":"managed_file","id":"` + globexID + `"}}`
	}
	for _, tc := range []struct {
		name  string
		event string
		leak  bool
	}{
		{"own failed attempt", event("admin", alice, "failure"), false},
		{"own denied attempt", event("admin", alice, "denied"), false},
		{"own API token's failed attempt", event("api_token", sweepActor, "failure"), false},
		{"own API token's denied attempt", event("api_token", sweepActor, "denied"), false},
		{"own successful action on a globex object", event("admin", alice, "success"), true},
		{"own API token's successful action on a globex object", event("api_token", sweepActor, "success"), true},
		{"own attempt of unknown outcome", event("admin", alice, "unknown"), true},
		{"globex event", event("admin", other, "success"), true},
		{"failed globex event", event("admin", other, "failure"), true},
		{"other acme admin's failed attempt", event("admin", dave, "failure"), true},
		{"other API token's failed attempt", event("api_token", other, "failure"), true},
		{"actor without id", event("admin", "", "failure"), true},
		{"device event", event("device", alice, "failure"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checked, err := withoutOwnFailedAttempts([]byte(`{"items":[`+tc.event+`],"total":1}`), own)
			if err != nil {
				t.Fatal(err)
			}
			if leaked := containsAny(checked, []string{globexID}) != ""; leaked != tc.leak {
				t.Fatalf("leak detected = %v, want %v: %s", leaked, tc.leak, checked)
			}
		})
	}
	if _, err := withoutOwnFailedAttempts([]byte(`{"title":"not a list"}`), own); err == nil {
		t.Fatal("a response without items passed the check unseen")
	}
}

// seedGlobexUpstream creates, directly in Authentik, an upstream group "globex-iso upstream …" whose only member is a
// user of paddock.globex: carol may list and import it, alice must neither see nor import it (plan M3b decision 1).
func seedGlobexUpstream(t *testing.T, w *isolationWorld) {
	t.Helper()
	ak, err := env.NewAuthentik()
	if err != nil {
		t.Fatal(err)
	}
	ctx := testContext(t, time.Minute)
	member := newDeviceUser(w.top, ak, "globex-iso-upstream", "globex.test", env.RootGroup("globex"))
	name := "globex-iso upstream " + uniqueSuffix()
	pk, err := ak.EnsureGroup(ctx, name)
	if err != nil {
		t.Fatal(err)
	}
	w.top.Cleanup(func() { _ = ak.Delete(context.Background(), "/core/groups/"+pk+"/") })
	if err := ak.AddToGroup(ctx, member.name, name); err != nil {
		t.Fatal(err)
	}
	w.globexUpstream = pk
	w.globexIDs = append(w.globexIDs, pk)
}

// hiddenPlatformRoutes are the platform operations that answer an organization administrator 404 not_found instead of
// 403: the retained audit log of a deleted organization is hidden from every caller who is no platform administrator
// (plan M17 §8 test 7, OFB-5).
var hiddenPlatformRoutes = map[string]bool{
	"GET /api/platform/v1/organizations/{id}/audit-events":                       true,
	"GET /api/platform/v1/organizations/{id}/audit-exports":                      true,
	"POST /api/platform/v1/organizations/{id}/audit-exports":                     true,
	"GET /api/platform/v1/organizations/{id}/audit-exports/{export_id}/download": true,
}

// TestPlatformEndpointsForbiddenForOrganizations extends the isolation gate to the platform API (plan M2b decision
// 20): an organization administrator gets 403 on every /api/platform/ operation, and 404 not_found on the hidden ones.
func TestPlatformEndpointsForbiddenForOrganizations(t *testing.T) {
	doc := loadSpec(t)
	alice := login(t, env.Alice)
	replacer := strings.NewReplacer("{id}", uuid.NewString(), "{export_id}", uuid.NewString(), "{version}", "9.9.9",
		"{name}", "paddock-agent", "{arch}", "amd64")
	n, hidden := 0, 0
	for path, item := range doc.Paths.Map() {
		if !strings.HasPrefix(path, "/api/platform/") {
			continue
		}
		for method := range item.Operations() {
			n++
			route := method + " " + path
			if hiddenPlatformRoutes[route] {
				hidden++
			}
			t.Run(route, func(t *testing.T) {
				var body any
				if method != http.MethodGet {
					body = map[string]any{}
				}
				target := replacer.Replace(path)
				if strings.Contains(target, "{") {
					t.Fatalf("path parameter of %s not substituted: %s", path, target)
				}
				if hiddenPlatformRoutes[route] {
					expectStatus(t, call(t, alice, method, target, body), http.StatusNotFound, "not_found")
					return
				}
				expectStatus(t, call(t, alice, method, target, body), http.StatusForbidden, "forbidden")
			})
		}
	}
	if hidden != len(hiddenPlatformRoutes) {
		t.Fatalf("%d of the %d hidden platform routes are in the contract", hidden, len(hiddenPlatformRoutes))
	}
	if n < 8 {
		t.Fatalf("only %d platform operations in the contract", n)
	}
}
