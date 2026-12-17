package authentik_test

import (
	"bufio"
	"context"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/phischl/paddock-mdm/server/internal/ports"
)

// deletionModels maps every collection an organization deletion reads or writes (plan M17 decision 10, PDK-1383a) to
// its Authentik model. Authentik's RBAC filter hides an object from a caller without view_<model>: a list answers empty
// and a detail answers 404, which DeleteOrganization reads as "already gone" and completes with the organization's data
// left in Authentik. A missing delete_<model> answers 403 and leaves the step failing.
func deletionModels() map[string]string {
	return map[string]string{
		"/api/v3/core/applications/":               "authentik_core.application",
		"/api/v3/providers/oauth2/":                "authentik_providers_oauth2.oauth2provider",
		"/api/v3/policies/expression/":             "authentik_policies_expression.expressionpolicy",
		"/api/v3/policies/bindings/":               "authentik_policies.policybinding",
		"/api/v3/propertymappings/provider/scope/": "authentik_providers_oauth2.scopemapping",
		"/api/v3/core/users/":                      "authentik_core.user",
		"/api/v3/core/groups/":                     "authentik_core.group",
		"/api/v3/core/tokens/":                     "authentik_core.token",
	}
}

// methodActions maps an HTTP method to the action of the permission Authentik checks for it.
func methodActions() map[string]string {
	return map[string]string{http.MethodGet: "view", http.MethodDelete: "delete", http.MethodPatch: "change",
		http.MethodPut: "change", http.MethodPost: "add"}
}

// TestServiceRoleMayDeleteOrganization (PDK-1383a): the paddock-service role in paddock-portal.yaml holds view_ and
// delete_ for every model a full organization deletion touches, plus the permission of every other request it sends.
// The models come from the requests DeleteOrganization sends to the fake, its helpers in other files included, so a
// new object kind cannot ship without its permissions; the fixture must reach every collection offboarding.go names.
func TestServiceRoleMayDeleteOrganization(t *testing.T) {
	requests := organizationDeletionRequests(t)
	needed, unmapped := deletionPermissions(requests)
	for _, r := range unmapped {
		t.Errorf("DeleteOrganization sends %s, which has no entry in deletionModels", r)
	}
	src, err := os.ReadFile("offboarding.go")
	if err != nil {
		t.Fatal(err)
	}
	literals := regexp.MustCompile(`"(/api/v3/[a-z0-9_/]+/)"`).FindAllStringSubmatch(string(src), -1)
	if len(literals) == 0 {
		t.Fatal("offboarding.go names no collection")
	}
	for _, m := range literals {
		if model, ok := deletionModels()[m[1]]; !ok || !slices.Contains(needed, view(model)) {
			t.Errorf("offboarding.go touches %s, which the deletion fixture never reaches", m[1])
		}
	}
	for collection, model := range deletionModels() {
		if !slices.Contains(needed, view(model)) || !slices.Contains(needed, del(model)) {
			t.Errorf("deletionModels lists %s, which the deletion fixture does not both read and delete", collection)
		}
	}
	if len(needed) < 2*len(deletionModels()) {
		t.Fatalf("checked %d permissions, want at least view_ and delete_ of %d models", len(needed), len(deletionModels()))
	}
	for _, p := range missingPermissions(needed, serviceRolePermissions(t)) {
		t.Errorf("service role lacks %s, which an organization deletion needs", p)
	}
}

// TestServiceRolePermissionCheckFindsEveryRemovedPermission is the mutation check: removing any one permission the
// deletion needs from the role makes the check report exactly that permission.
func TestServiceRolePermissionCheckFindsEveryRemovedPermission(t *testing.T) {
	needed, _ := deletionPermissions(organizationDeletionRequests(t))
	granted := serviceRolePermissions(t)
	for _, p := range needed {
		without := slices.DeleteFunc(slices.Clone(granted), func(g string) bool { return g == p })
		if got := missingPermissions(needed, without); !slices.Equal(got, []string{p}) {
			t.Errorf("role without %s: check reports %v, want [%s]", p, got, p)
		}
	}
}

// organizationDeletionRequests runs DeleteOrganization against the fake with every kind of object present: the device
// login application, provider, access policy with its bindings, groups mapping, role groups, a Paddock-created user and
// members with a sign-in setup link and the mark paddock_password_by_link. It returns the requests of the deletion.
func organizationDeletionRequests(t *testing.T) []string {
	t.Helper()
	f, srv := newFake(t)
	c := client(srv)
	ctx := context.Background()
	if _, err := c.EnsureOrganization(ctx, "acme"); err != nil {
		t.Fatal(err)
	}
	local, err := c.CreateUser(ctx, "acme", ports.NewIdentityUser{Username: "local", Name: "Local", Email: "l@example.org"})
	if err != nil {
		t.Fatal(err)
	}
	f.users[900] = &fakeUser{pk: 900, username: "synced", attributes: map[string]any{},
		groups: []string{f.groupByName("paddock.acme").pk}}
	for _, pk := range []string{local, "900"} {
		if _, err := c.RecoveryLink(ctx, pk); err != nil {
			t.Fatal(err)
		}
		if err := c.SetUserAttribute(ctx, pk, ports.AttrPasswordByLink, true); err != nil {
			t.Fatal(err)
		}
	}
	f.mu.Lock()
	start := len(f.requests)
	f.mu.Unlock()
	if _, err := c.DeleteOrganization(ctx, "acme"); err != nil {
		t.Fatal(err)
	}
	if left := f.remains("acme"); len(left) != 0 {
		t.Fatalf("left in Authentik: %v", left)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.requests[start:])
}

// deletionPermissions returns the sorted permissions the requests ("METHOD path") need: view_ and delete_ of every
// model they touch, and the permission of each request's own method. A request outside deletionModels, or below an
// object (an action such as /set_password/), is returned in unmapped.
func deletionPermissions(requests []string) (needed, unmapped []string) {
	set, models := map[string]bool{}, deletionModels()
	for _, r := range requests {
		method, path, _ := strings.Cut(r, " ")
		model, action := "", methodActions()[method]
		for collection, m := range models {
			rest, ok := strings.CutPrefix(path, collection)
			if ok && (rest == "" || (strings.Count(rest, "/") == 1 && strings.HasSuffix(rest, "/"))) {
				model = m
			}
		}
		if model == "" || action == "" {
			unmapped = append(unmapped, r)
			continue
		}
		set[view(model)], set[del(model)], set[permission(model, action)] = true, true, true
	}
	return slices.Sorted(maps.Keys(set)), unmapped
}

// missingPermissions returns the permissions of needed that granted lacks, in the order of needed.
func missingPermissions(needed, granted []string) []string {
	var missing []string
	for _, p := range needed {
		if !slices.Contains(granted, p) {
			missing = append(missing, p)
		}
	}
	return missing
}

// permission returns the Django permission of action on model ("app.model"): app.action_model.
func permission(model, action string) string {
	app, name, _ := strings.Cut(model, ".")
	return app + "." + action + "_" + name
}

func view(model string) string { return permission(model, "view") }

func del(model string) string { return permission(model, "delete") }

// serviceRolePermissions returns the permissions of the role with id service-role in paddock-portal.yaml, read as
// text: the blueprint uses Authentik's custom YAML tags.
func serviceRolePermissions(t *testing.T) []string {
	t.Helper()
	path := filepath.Join("..", "..", "..", "..", "deploy", "compose", "authentik", "blueprints", "paddock-portal.yaml")
	f, err := os.Open(path) //nolint:gosec // fixed path in the repository
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var perms []string
	inRole, inPerms := false, false
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case !inRole:
			inRole = line == "id: service-role"
		case !inPerms:
			inPerms = line == "permissions:"
		case strings.HasPrefix(line, "#"):
		case strings.HasPrefix(line, "- ") && !strings.HasPrefix(line, "- model:"):
			perms = append(perms, strings.TrimSpace(strings.TrimPrefix(line, "- ")))
		default:
			return perms
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if len(perms) == 0 {
		t.Fatal("paddock-portal.yaml has no permissions under id: service-role")
	}
	return perms
}
