package acceptance

import (
	"net/http"
	"slices"
	"testing"

	"github.com/phischl/paddock-mdm/test/acceptance/internal/env"
)

// offboardingSteps are the eight offboarding steps in their fixed order (plan M20 §6.4).
var offboardingSteps = []string{"lock_user", "remove_group_memberships", "remove_login_assignments",
	"remove_profile_assignments", "remove_device_ownership", "rotate_local_admin", "revoke_api_tokens", "delete_user"}

// offboardBody is the body of POST /users/{id}/offboard with a valid reason.
func offboardBody(username string, steps ...string) map[string]any {
	return map[string]any{"steps": steps, "reason": "left the company", "confirm_username": username}
}

type userOffboarding struct {
	ID            string `json:"id"`
	State         string `json:"state"`
	CorrelationID string `json:"correlation_id"`
	Steps         []struct {
		Step   string `json:"step"`
		Status string `json:"status"`
		Detail string `json:"detail"`
		Count  int    `json:"count"`
	} `json:"steps"`
}

// finishedOffboarding offboards a new local acme user with a step that changes nothing in the identity provider and
// returns the completed record's ID.
func finishedOffboarding(t *testing.T, alice *env.Portal) string {
	t.Helper()
	id, username := localUserIn(t, alice, "off", "acme.test")
	res := call(t, alice, http.MethodPost, "/api/v1/users/"+id+"/offboard", offboardBody(username, "revoke_api_tokens"))
	expectStatus(t, res, http.StatusOK, "")
	var rec userOffboarding
	if err := res.JSON(&rec); err != nil || rec.State != "completed" {
		t.Fatalf("offboarding %s: %v", res.Body, err)
	}
	return rec.ID
}

// TestUserOffboarding (plan M20 §8, F-20-1, F-20-2): an organization administrator sees the plan of a user, runs every
// step but delete_user and gets one record with the outcome of each step; the events of the offboarding and of its
// steps share the request's correlation ID; an auditor reads the record, an operator gets 403 and an administrator of
// another organization 404.
func TestUserOffboarding(t *testing.T) {
	alice, bob, carol := login(t, env.Alice), login(t, env.Bob), login(t, env.Carol)
	id, username := localUserIn(t, alice, "offboard", "acme.test")
	group := userGroup(t, alice)
	expectStatus(t, call(t, alice, http.MethodPost, "/api/v1/user-groups/"+group+"/members", map[string]string{"user_id": id}),
		http.StatusNoContent, "")

	res := call(t, alice, http.MethodGet, "/api/v1/users/"+id+"/offboarding-plan", nil)
	expectStatus(t, res, http.StatusOK, "")
	var plan struct {
		User struct {
			Username string `json:"username"`
		} `json:"user"`
		GroupMemberships []struct {
			ID            string `json:"id"`
			OwnedUpstream bool   `json:"owned_upstream"`
		} `json:"group_memberships"`
		Steps []struct {
			Step      string `json:"step"`
			Available bool   `json:"available"`
		} `json:"steps"`
	}
	if err := res.JSON(&plan); err != nil {
		t.Fatal(err)
	}
	var steps []string
	for _, s := range plan.Steps {
		steps = append(steps, s.Step)
	}
	if plan.User.Username != username || len(plan.GroupMemberships) != 1 || plan.GroupMemberships[0].ID != group ||
		plan.GroupMemberships[0].OwnedUpstream || !slices.Equal(steps, offboardingSteps) {
		t.Fatalf("plan %s", res.Body)
	}

	operator := mfaTempUser(t, "offboard-operator", env.RoleGroup("acme", "operators"))
	body := offboardBody(username, offboardingSteps[:7]...)
	for _, r := range []env.Response{
		call(t, operator.Portal, http.MethodGet, "/api/v1/users/"+id+"/offboarding-plan", nil),
		call(t, operator.Portal, http.MethodPost, "/api/v1/users/"+id+"/offboard", body),
		call(t, operator.Portal, http.MethodGet, "/api/v1/user-offboardings", nil),
	} {
		expectStatus(t, r, http.StatusForbidden, "forbidden")
	}
	for _, r := range []env.Response{
		call(t, carol, http.MethodGet, "/api/v1/users/"+id+"/offboarding-plan", nil),
		call(t, carol, http.MethodPost, "/api/v1/users/"+id+"/offboard", body),
	} {
		expectStatus(t, r, http.StatusNotFound, "not_found")
	}
	wrongName := offboardBody("someone-else@acme.test", "lock_user")
	expectStatus(t, call(t, alice, http.MethodPost, "/api/v1/users/"+id+"/offboard", wrongName), http.StatusUnprocessableEntity, "invalid_request")

	res = call(t, alice, http.MethodPost, "/api/v1/users/"+id+"/offboard", body)
	expectStatus(t, res, http.StatusOK, "")
	var rec userOffboarding
	if err := res.JSON(&rec); err != nil {
		t.Fatal(err)
	}
	if rec.State != "completed" || len(rec.Steps) != 7 || rec.CorrelationID != res.RequestID {
		t.Fatalf("record %s", res.Body)
	}
	for _, s := range rec.Steps {
		if s.Status != "done" && (s.Status != "skipped" || s.Detail == "") {
			t.Errorf("step %+v", s)
		}
	}
	// Every event of the run shares the request's correlation ID (plan M20 decision 24, F-20-1): one of each code.
	for _, code := range []string{"user.offboarding_started", "user.locked", "user_group.member_removed", "user.offboarding_completed"} {
		expectOneEventOfCode(t, alice, res.RequestID, code, "success")
	}

	res = call(t, bob, http.MethodGet, "/api/v1/user-offboardings/"+rec.ID, nil)
	expectStatus(t, res, http.StatusOK, "")
	res = call(t, bob, http.MethodGet, "/api/v1/user-offboardings?q="+username, nil)
	expectStatus(t, res, http.StatusOK, "")
	var page struct {
		Items []userOffboarding `json:"items"`
		Total int               `json:"total"`
	}
	if err := res.JSON(&page); err != nil || page.Total != 1 || page.Items[0].ID != rec.ID {
		t.Fatalf("auditor list %s: %v", res.Body, err)
	}
	expectStatus(t, call(t, carol, http.MethodGet, "/api/v1/user-offboardings/"+rec.ID, nil), http.StatusNotFound, "not_found")
}
