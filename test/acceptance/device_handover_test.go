package acceptance

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/phischl/paddock-mdm/test/acceptance/internal/env"
)

func handoverChecklistPath(deviceID, handoverID string) string {
	return "/api/v1/devices/" + deviceID + "/handovers/" + handoverID + "/checklist"
}

// handoverBody is a hand-over request to the given new owners with both switches left at their default (on).
func handoverBody(hostname string, newOwners []string) map[string]any {
	if newOwners == nil {
		newOwners = []string{}
	}
	return map[string]any{"new_owner_ids": newOwners, "reason": "laptop moves to a colleague", "confirm_hostname": hostname}
}

// handoverCaseDevice enrolls an active device for one hand-over case and returns its ID and hostname.
func handoverCaseDevice(t *testing.T, w *auditWorld) (id, hostname string) {
	t.Helper()
	hostname = "a3-handover-" + uniqueSuffix()
	return activeDevice(t, w.alice, "", hostname).DeviceID, hostname
}

// handOver hands the device over as p and returns the ID of the recorded hand-over.
func handOver(t *testing.T, p *env.Portal, deviceID, hostname string, newOwners []string) string {
	t.Helper()
	res := call(t, p, http.MethodPost, "/api/v1/devices/"+deviceID+"/hand-over", handoverBody(hostname, newOwners))
	expectStatus(t, res, http.StatusOK, "")
	var out struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(res.Body, &out); err != nil || out.ID == "" {
		t.Fatalf("hand-over %s: %v", res.Body, err)
	}
	return out.ID
}

type handoverRecord struct {
	ID             string `json:"id"`
	PreviousOwners []struct {
		Username string `json:"username"`
	} `json:"previous_owners"`
	NewOwners []struct {
		Username string `json:"username"`
	} `json:"new_owners"`
	BootPinChanged          bool `json:"boot_pin_changed"`
	PreviousUserDataHandled bool `json:"previous_user_data_handled"`
	MovedLoginAssignments   bool `json:"moved_login_assignments"`
	RotatedLocalAdmin       bool `json:"rotated_local_admin"`
}

// TestDeviceHandover is gate F-21-1 of plan M20: an operator without a step-up hands an active device over, which
// replaces the owners, moves the previous owner's direct login assignment to the new owner, issues exactly one
// rotate_admin_password and records one device.handed_over event with an empty checklist; the checklist is edited
// and audited; refusals and organization isolation hold. The hand-over is not guarded by a step-up or four-eyes.
func TestDeviceHandover(t *testing.T) {
	alice := login(t, env.Alice)
	operator := operatorUser(t)
	bob := login(t, env.Bob)
	carol := login(t, env.Carol)
	hostname := "handover-" + uniqueSuffix()
	dev := activeDevice(t, alice, "", hostname)
	prev, prevName := localUserIn(t, alice, "prev", "acme.test")
	next, nextName := localUserIn(t, alice, "next", "acme.test")
	base := "/api/v1/devices/" + dev.DeviceID

	expectStatus(t, call(t, operator.Portal, http.MethodPut, base+"/owners", map[string]any{"user_ids": []string{prev}}), http.StatusOK, "")
	expectStatus(t, call(t, operator.Portal, http.MethodPut, base+"/login-assignment",
		map[string]any{"users": []string{prev}, "groups": []string{}}), http.StatusOK, "")

	res := call(t, operator.Portal, http.MethodPost, base+"/hand-over", handoverBody(hostname, []string{next}))
	expectStatus(t, res, http.StatusOK, "")
	var rec handoverRecord
	if err := json.Unmarshal(res.Body, &rec); err != nil || len(rec.NewOwners) != 1 || rec.NewOwners[0].Username != nextName ||
		len(rec.PreviousOwners) != 1 || rec.PreviousOwners[0].Username != prevName || rec.BootPinChanged || rec.PreviousUserDataHandled ||
		!rec.MovedLoginAssignments || !rec.RotatedLocalAdmin {
		t.Fatalf("hand-over %s: %v", res.Body, err)
	}
	ev := expectOneEvent(t, alice, res.RequestID, "device.handed_over", "success")
	if asJSON(t, ev.Params["previous_owners"]) != asJSON(t, []string{prevName}) || asJSON(t, ev.Params["new_owners"]) != asJSON(t, []string{nextName}) {
		t.Fatalf("event params %+v", ev.Params)
	}

	res = call(t, bob, http.MethodGet, base, nil)
	expectStatus(t, res, http.StatusOK, "")
	var got struct {
		Owners          []struct{ ID string } `json:"owners"`
		LoginAssignment struct {
			Users []struct{ ID string } `json:"users"`
		} `json:"login_assignment"`
	}
	if err := json.Unmarshal(res.Body, &got); err != nil || len(got.Owners) != 1 || got.Owners[0].ID != next ||
		len(got.LoginAssignment.Users) != 1 || got.LoginAssignment.Users[0].ID != next {
		t.Fatalf("device after the hand-over: %s (%v)", res.Body, err)
	}
	res = call(t, bob, http.MethodGet, base+"/commands", nil)
	expectStatus(t, res, http.StatusOK, "")
	var cmds struct {
		Items []struct {
			Type, Status string
		} `json:"items"`
	}
	if err := json.Unmarshal(res.Body, &cmds); err != nil || len(cmds.Items) != 1 || cmds.Items[0].Type != "rotate_admin_password" || cmds.Items[0].Status != "pending" {
		t.Fatalf("commands after the hand-over: %s (%v)", res.Body, err)
	}

	res = call(t, operator.Portal, http.MethodPut, handoverChecklistPath(dev.DeviceID, rec.ID),
		map[string]any{"boot_pin_changed": true, "previous_user_data_handled": true})
	expectStatus(t, res, http.StatusOK, "")
	ev = expectOneEvent(t, alice, res.RequestID, "device.handover_checklist_changed", "success")
	if ev.Params["boot_pin_changed"] != true || ev.Params["handover_id"] != rec.ID {
		t.Fatalf("checklist event params %+v", ev.Params)
	}
	res = call(t, bob, http.MethodGet, base+"/handovers", nil)
	expectStatus(t, res, http.StatusOK, "")
	var page struct {
		Items []handoverRecord `json:"items"`
		Total int              `json:"total"`
	}
	if err := json.Unmarshal(res.Body, &page); err != nil || page.Total != 1 || !page.Items[0].BootPinChanged || !page.Items[0].PreviousUserDataHandled {
		t.Fatalf("hand-overs %s: %v", res.Body, err)
	}

	// A hand-over of this device under another device's path is not found.
	otherHost := "handover-other-" + uniqueSuffix()
	other := activeDevice(t, alice, "", otherHost)
	expectStatus(t, call(t, alice, http.MethodPut, handoverChecklistPath(other.DeviceID, rec.ID),
		map[string]any{"boot_pin_changed": false, "previous_user_data_handled": false}), http.StatusNotFound, "not_found")

	// Switches off: the login assignment stays and no command is issued.
	body := handoverBody(otherHost, []string{next})
	body["move_login_assignments"], body["rotate_local_admin"] = false, false
	expectStatus(t, call(t, alice, http.MethodPut, "/api/v1/devices/"+other.DeviceID+"/login-assignment",
		map[string]any{"users": []string{prev}, "groups": []string{}}), http.StatusOK, "")
	expectStatus(t, call(t, alice, http.MethodPost, "/api/v1/devices/"+other.DeviceID+"/hand-over", body), http.StatusOK, "")
	res = call(t, bob, http.MethodGet, "/api/v1/devices/"+other.DeviceID, nil)
	if err := json.Unmarshal(res.Body, &got); err != nil || len(got.LoginAssignment.Users) != 1 || got.LoginAssignment.Users[0].ID != prev {
		t.Fatalf("login assignment with move_login_assignments false: %s (%v)", res.Body, err)
	}
	res = call(t, bob, http.MethodGet, "/api/v1/devices/"+other.DeviceID+"/commands", nil)
	if err := json.Unmarshal(res.Body, &cmds); err != nil || len(cmds.Items) != 0 {
		t.Fatalf("commands with rotate_local_admin false: %s (%v)", res.Body, err)
	}

	wrong := handoverBody("not-the-hostname", []string{next})
	expectStatus(t, call(t, alice, http.MethodPost, base+"/hand-over", wrong), http.StatusUnprocessableEntity, "invalid_request")
	expectStatus(t, call(t, bob, http.MethodPost, base+"/hand-over", handoverBody(hostname, []string{next})), http.StatusForbidden, "forbidden")
	expectStatus(t, call(t, carol, http.MethodPost, base+"/hand-over", handoverBody(hostname, []string{})), http.StatusNotFound, "not_found")
	expectStatus(t, call(t, carol, http.MethodGet, base+"/handovers", nil), http.StatusNotFound, "not_found")
	expectStatus(t, call(t, carol, http.MethodPut, handoverChecklistPath(dev.DeviceID, rec.ID),
		map[string]any{"boot_pin_changed": true, "previous_user_data_handled": true}), http.StatusNotFound, "not_found")
}
