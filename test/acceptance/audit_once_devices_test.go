package acceptance

import (
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/pkg/protocol"
	"github.com/phischl/paddock-mdm/test/acceptance/devicesim"
	"github.com/phischl/paddock-mdm/test/acceptance/internal/env"
)

// pendingDevice enrolls a device with a manual-approval token and returns its ID.
func pendingDevice(t *testing.T, w *auditWorld) string {
	t.Helper()
	tok := createToken(t, w.alice, tokenOptions{})
	_, s := enroll(t, tok.EnrollmentConfig, "a3-pending-"+uniqueSuffix())
	if s.Status != protocol.EnrollPending {
		t.Fatalf("enrollment %+v, want pending", s)
	}
	return s.DeviceID
}

// quarantinedDevice clones an active device and lets the clone check in with a stale sequence number.
func quarantinedDevice(t *testing.T, w *auditWorld) string {
	t.Helper()
	d := activeDevice(t, w.alice, "", "a3-clone-"+uniqueSuffix())
	clone := d.Clone()
	ctx := testContext(t, time.Minute)
	for _, dev := range []*devicesim.Device{d, d, clone} {
		if _, res, err := dev.Checkin(ctx); err != nil || res.Status != http.StatusOK {
			t.Fatalf("checkin: %v %d", err, res.Status)
		}
	}
	waitDevice(t, w.alice, d.DeviceID, 15*time.Second, func(s deviceState) bool { return s.State == "quarantined" })
	return d.DeviceID
}

// deviceAction returns the cases of POST /api/v1/devices/{id}/<action>: success on a device in a state that allows
// it, denial for the auditor, a missing device, and a conflict on a device in a state that does not.
func deviceAction(action, code string, allowed, refused func(t *testing.T, w *auditWorld) string) []auditCase {
	path := func(id string) string { return "/api/v1/devices/" + id + "/" + action }
	return []auditCase{
		{"success", func(t *testing.T, w *auditWorld) {
			res := call(t, w.alice, http.MethodPost, path(allowed(t, w)), nil)
			expectStatus(t, res, http.StatusOK, "")
			expectOneEvent(t, w.alice, res.RequestID, code, "success")
		}},
		{"wrong role", func(t *testing.T, w *auditWorld) {
			res := call(t, w.bob, http.MethodPost, path(allowed(t, w)), nil)
			expectStatus(t, res, http.StatusForbidden, "forbidden")
			expectOneEvent(t, w.alice, res.RequestID, code, "denied")
		}},
		{"not found", func(t *testing.T, w *auditWorld) {
			res := call(t, w.alice, http.MethodPost, path(uuid.NewString()), nil)
			expectStatus(t, res, http.StatusNotFound, "not_found")
			expectOneEvent(t, w.alice, res.RequestID, code, "failure")
		}},
		{"conflict", func(t *testing.T, w *auditWorld) {
			res := call(t, w.alice, http.MethodPost, path(refused(t, w)), nil)
			expectStatus(t, res, http.StatusConflict, "invalid_state")
			expectOneEvent(t, w.alice, res.RequestID, code, "failure")
		}},
	}
}

// adoptedDevice enrolls an active adopted (report-only) device and returns its ID and hostname.
func adoptedDevice(t *testing.T, w *auditWorld) (string, string) {
	t.Helper()
	hostname := "a3-adopted-" + uniqueSuffix()
	d := newSim(t, createToken(t, w.alice, tokenOptions{autoApprove: true}).EnrollmentConfig)
	d.EnrollmentMethod = protocol.EnrollmentAdopted
	if res, err := d.Enroll(testContext(t, time.Minute), hostname); err != nil || res.Status != http.StatusAccepted {
		t.Fatalf("enroll: %v HTTP %d %s", err, res.Status, res.Body)
	}
	s, err := d.WaitEnrollment(testContext(t, 30*time.Second), func(s protocol.EnrollStatus) bool { return s.Status != protocol.EnrollProcessing })
	if err != nil || s.Status != protocol.EnrollActive {
		t.Fatalf("enrollment %+v, %v", s, err)
	}
	return s.DeviceID, hostname
}

// enforceCases are the cases of POST /api/v1/devices/{id}/enforce (plan M11 decision 42): success on an adopted
// device with its hostname, denial for the auditor, a missing device, a hostname that does not match and an enforced
// device.
func enforceCases() []auditCase {
	const code = "device.enforcement_enabled"
	path := func(id string) string { return "/api/v1/devices/" + id + "/enforce" }
	return []auditCase{
		{"success", func(t *testing.T, w *auditWorld) {
			id, hostname := adoptedDevice(t, w)
			res := call(t, w.alice, http.MethodPost, path(id), map[string]any{"hostname": hostname})
			expectStatus(t, res, http.StatusOK, "")
			expectOneEvent(t, w.alice, res.RequestID, code, "success")
		}},
		{"wrong role", func(t *testing.T, w *auditWorld) {
			id, hostname := adoptedDevice(t, w)
			res := call(t, w.bob, http.MethodPost, path(id), map[string]any{"hostname": hostname})
			expectStatus(t, res, http.StatusForbidden, "forbidden")
			expectOneEvent(t, w.alice, res.RequestID, code, "denied")
		}},
		{"not found", func(t *testing.T, w *auditWorld) {
			res := call(t, w.alice, http.MethodPost, path(uuid.NewString()), map[string]any{"hostname": "x"})
			expectStatus(t, res, http.StatusNotFound, "not_found")
			expectOneEvent(t, w.alice, res.RequestID, code, "failure")
		}},
		{"hostname mismatch", func(t *testing.T, w *auditWorld) {
			id, hostname := adoptedDevice(t, w)
			res := call(t, w.alice, http.MethodPost, path(id), map[string]any{"hostname": hostname + "x"})
			expectStatus(t, res, http.StatusBadRequest, "invalid_request")
			expectOneEvent(t, w.alice, res.RequestID, code, "failure")
		}},
		{"conflict", func(t *testing.T, w *auditWorld) {
			d := activeDevice(t, w.alice, "", "a3-enforced-"+uniqueSuffix())
			res := call(t, w.alice, http.MethodPost, path(d.DeviceID), map[string]any{"hostname": getDevice(t, w.alice, d.DeviceID).Hostname})
			expectStatus(t, res, http.StatusConflict, "invalid_state")
			expectOneEvent(t, w.alice, res.RequestID, code, "failure")
		}},
	}
}

func activeID(t *testing.T, w *auditWorld) string {
	return activeDevice(t, w.alice, "", "a3-active-"+uniqueSuffix()).DeviceID
}

func tokenBody(maxUses int) map[string]any {
	return map[string]any{"name": uniqueName("a3 token"), "max_uses": maxUses, "auto_approve": false,
		"expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}
}

// managedCases returns the cases of the managed file or unit operations below collection. valid is a body for
// create and update; created objects belong to a new device group without devices and are deleted when the case
// ends (plan M2.1 decision 3).
func managedCases(collection, kind string, valid func() map[string]any, invalid map[string]any, invalidCode string, invalidStatus int) map[string][]auditCase {
	scoped := func(t *testing.T, w *auditWorld) map[string]any {
		body := valid()
		body["device_group_id"] = namedGroup(t, w.alice, "a3 managed")
		return body
	}
	created := func(t *testing.T, w *auditWorld, res env.Response) string {
		expectStatus(t, res, http.StatusCreated, "")
		return createdID(t, w.alice, collection, res)
	}
	create := func(t *testing.T, w *auditWorld) string {
		return created(t, w, call(t, w.alice, http.MethodPost, collection, scoped(t, w)))
	}
	return map[string][]auditCase{
		"POST " + collection: {
			{"success", func(t *testing.T, w *auditWorld) {
				res := call(t, w.alice, http.MethodPost, collection, scoped(t, w))
				created(t, w, res)
				expectOneEvent(t, w.alice, res.RequestID, kind+".created", "success")
			}},
			{"validation failure", func(t *testing.T, w *auditWorld) {
				res := call(t, w.alice, http.MethodPost, collection, invalid)
				expectStatus(t, res, invalidStatus, invalidCode)
				expectOneEvent(t, w.alice, res.RequestID, kind+".created", "failure")
			}},
			{"wrong role", func(t *testing.T, w *auditWorld) {
				res := call(t, w.bob, http.MethodPost, collection, scoped(t, w))
				expectStatus(t, res, http.StatusForbidden, "forbidden")
				expectOneEvent(t, w.alice, res.RequestID, kind+".created", "denied")
			}},
			{"conflict", func(t *testing.T, w *auditWorld) {
				body := scoped(t, w)
				created(t, w, call(t, w.alice, http.MethodPost, collection, body))
				res := call(t, w.alice, http.MethodPost, collection, body)
				expectStatus(t, res, http.StatusConflict, "already_exists")
				expectOneEvent(t, w.alice, res.RequestID, kind+".created", "failure")
			}},
		},
		"PATCH " + collection + "/{id}": {
			{"success", func(t *testing.T, w *auditWorld) {
				res := call(t, w.alice, http.MethodPatch, collection+"/"+create(t, w), valid())
				expectStatus(t, res, http.StatusOK, "")
				expectOneEvent(t, w.alice, res.RequestID, kind+".updated", "success")
			}},
			{"validation failure", func(t *testing.T, w *auditWorld) {
				res := call(t, w.alice, http.MethodPatch, collection+"/"+create(t, w), invalid)
				expectStatus(t, res, invalidStatus, invalidCode)
				expectOneEvent(t, w.alice, res.RequestID, kind+".updated", "failure")
			}},
			{"wrong role", func(t *testing.T, w *auditWorld) {
				res := call(t, w.bob, http.MethodPatch, collection+"/"+create(t, w), valid())
				expectStatus(t, res, http.StatusForbidden, "forbidden")
				expectOneEvent(t, w.alice, res.RequestID, kind+".updated", "denied")
			}},
			{"not found", func(t *testing.T, w *auditWorld) {
				res := call(t, w.alice, http.MethodPatch, collection+"/"+uuid.NewString(), valid())
				expectStatus(t, res, http.StatusNotFound, "not_found")
				expectOneEvent(t, w.alice, res.RequestID, kind+".updated", "failure")
			}},
		},
		"DELETE " + collection + "/{id}": {
			{"success", func(t *testing.T, w *auditWorld) {
				res := call(t, w.alice, http.MethodDelete, collection+"/"+create(t, w), nil)
				expectStatus(t, res, http.StatusNoContent, "")
				expectOneEvent(t, w.alice, res.RequestID, kind+".deleted", "success")
			}},
			{"validation failure", func(t *testing.T, w *auditWorld) {
				res := call(t, w.alice, http.MethodDelete, collection+"/not-a-uuid", nil)
				expectStatus(t, res, http.StatusBadRequest, "invalid_request")
				expectOneEvent(t, w.alice, res.RequestID, kind+".deleted", "failure")
			}},
			{"wrong role", func(t *testing.T, w *auditWorld) {
				res := call(t, w.bob, http.MethodDelete, collection+"/"+create(t, w), nil)
				expectStatus(t, res, http.StatusForbidden, "forbidden")
				expectOneEvent(t, w.alice, res.RequestID, kind+".deleted", "denied")
			}},
			{"not found", func(t *testing.T, w *auditWorld) {
				res := call(t, w.alice, http.MethodDelete, collection+"/"+uuid.NewString(), nil)
				expectStatus(t, res, http.StatusNotFound, "not_found")
				expectOneEvent(t, w.alice, res.RequestID, kind+".deleted", "failure")
			}},
		},
	}
}

func uninstallPath(id string) string { return "/api/v1/devices/" + id + "/uninstall" }

func uninstallCaseBody(hostname string) map[string]any {
	return map[string]any{"mode": "leave", "confirm_hostname": hostname, "reason": "gate A3"}
}

func encryptPath(id string) string { return "/api/v1/devices/" + id + "/encrypt" }

func encryptCaseBody(hostname string) map[string]any {
	return map[string]any{"confirm_hostname": hostname, "reason": "gate A3", "backup_confirmed": true}
}

// uninstallCaseDevice enrolls an active device for one uninstall case and returns its ID and hostname.
func uninstallCaseDevice(t *testing.T, w *auditWorld) (string, string) {
	t.Helper()
	d := activeDevice(t, w.alice, "", "ao-un-"+uniqueSuffix())
	return d.DeviceID, getDevice(t, w.alice, d.DeviceID).Hostname
}

// steppedUpAdmin signs an administrator of the gate's pool in on a session of its own and steps it up: a step-up
// changes the session it runs in.
func steppedUpAdmin(t *testing.T, w *auditWorld) *env.Portal {
	t.Helper()
	user := w.admins.take()
	admin := login(t, user)
	stepUp(t, admin, user, true)
	return admin
}

// deviceAuditCases are the A3 cases of the M2a operations (plan M2a §8: the existing gates include them).
var deviceAuditCases = func() map[string][]auditCase {
	rotate := func(id string) string { return "/api/v1/devices/" + id + "/local-admin/rotate" }
	reveal := func(id string) string { return "/api/v1/devices/" + id + "/local-admin/reveal" }
	cases := map[string][]auditCase{
		// Each reveal case signs in on its own: a step-up changes the session it runs in.
		"POST /api/v1/devices/{id}/local-admin/reveal": {
			{"success", func(t *testing.T, w *auditWorld) {
				user := w.admins.take()
				admin := login(t, user)
				d, _, _ := escrowedDevice(t, admin)
				stepUp(t, admin, user, true)
				res := call(t, admin, http.MethodPost, reveal(d.DeviceID), map[string]any{"confirm_hostname": getDevice(t, admin, d.DeviceID).Hostname})
				expectStatus(t, res, http.StatusOK, "")
				expectOneEvent(t, w.alice, res.RequestID, "local_admin.revealed", "success")
			}},
			{"no step-up", func(t *testing.T, w *auditWorld) {
				res := call(t, login(t, env.Alice), http.MethodPost, reveal(activeID(t, w)), map[string]any{"confirm_hostname": "x"})
				expectStatus(t, res, http.StatusForbidden, "step_up_required")
				expectOneEvent(t, w.alice, res.RequestID, "local_admin.revealed", "denied")
			}},
			{"wrong role", func(t *testing.T, w *auditWorld) {
				res := call(t, w.bob, http.MethodPost, reveal(activeID(t, w)), map[string]any{"confirm_hostname": "x"})
				expectStatus(t, res, http.StatusForbidden, "forbidden")
				expectOneEvent(t, w.alice, res.RequestID, "local_admin.revealed", "denied")
			}},
			{"validation failure", func(t *testing.T, w *auditWorld) {
				user := w.admins.take()
				admin := login(t, user)
				stepUp(t, admin, user, true)
				res := call(t, admin, http.MethodPost, reveal(activeID(t, w)), map[string]any{"confirm_hostname": "not-the-hostname"})
				expectStatus(t, res, http.StatusBadRequest, "invalid_request")
				expectOneEvent(t, w.alice, res.RequestID, "local_admin.revealed", "failure")
				res = call(t, admin, http.MethodPost, reveal(uuid.NewString()), map[string]any{"confirm_hostname": "x"})
				expectStatus(t, res, http.StatusNotFound, "not_found")
				expectOneEvent(t, w.alice, res.RequestID, "local_admin.revealed", "failure")
			}},
		},
		"POST /api/v1/devices/{id}/local-admin/rotate": {
			{"success", func(t *testing.T, w *auditWorld) {
				res := call(t, w.alice, http.MethodPost, rotate(activeID(t, w)), nil)
				expectStatus(t, res, http.StatusAccepted, "")
				expectOneEvent(t, w.alice, res.RequestID, "local_admin.rotation_requested", "success")
			}},
			{"wrong role", func(t *testing.T, w *auditWorld) {
				res := call(t, w.bob, http.MethodPost, rotate(activeID(t, w)), nil)
				expectStatus(t, res, http.StatusForbidden, "forbidden")
				expectOneEvent(t, w.alice, res.RequestID, "local_admin.rotation_requested", "denied")
			}},
			{"not found", func(t *testing.T, w *auditWorld) {
				res := call(t, w.alice, http.MethodPost, rotate(uuid.NewString()), nil)
				expectStatus(t, res, http.StatusNotFound, "not_found")
				expectOneEvent(t, w.alice, res.RequestID, "local_admin.rotation_requested", "failure")
			}},
			{"conflict", func(t *testing.T, w *auditWorld) {
				res := call(t, w.alice, http.MethodPost, rotate(pendingDevice(t, w)), nil)
				expectStatus(t, res, http.StatusConflict, "invalid_state")
				expectOneEvent(t, w.alice, res.RequestID, "local_admin.rotation_requested", "failure")
			}},
		},
		"POST /api/v1/enrollment-tokens": {
			{"success", func(t *testing.T, w *auditWorld) {
				res := call(t, w.alice, http.MethodPost, "/api/v1/enrollment-tokens", tokenBody(1))
				expectStatus(t, res, http.StatusCreated, "")
				createdTokenOf(t, w.alice, res)
				expectOneEvent(t, w.alice, res.RequestID, "enrollment_token.created", "success")
			}},
			{"validation failure", func(t *testing.T, w *auditWorld) {
				res := call(t, w.alice, http.MethodPost, "/api/v1/enrollment-tokens", tokenBody(0))
				expectStatus(t, res, http.StatusBadRequest, "invalid_request")
				expectOneEvent(t, w.alice, res.RequestID, "enrollment_token.created", "failure")
			}},
			{"wrong role", func(t *testing.T, w *auditWorld) {
				res := call(t, w.bob, http.MethodPost, "/api/v1/enrollment-tokens", tokenBody(1))
				expectStatus(t, res, http.StatusForbidden, "forbidden")
				expectOneEvent(t, w.alice, res.RequestID, "enrollment_token.created", "denied")
			}},
		},
		"POST /api/v1/enrollment-tokens/{id}/revoke": {
			{"success", func(t *testing.T, w *auditWorld) {
				res := call(t, w.alice, http.MethodPost, "/api/v1/enrollment-tokens/"+createToken(t, w.alice, tokenOptions{}).Token.ID+"/revoke", nil)
				expectStatus(t, res, http.StatusOK, "")
				expectOneEvent(t, w.alice, res.RequestID, "enrollment_token.revoked", "success")
			}},
			{"validation failure", func(t *testing.T, w *auditWorld) {
				res := call(t, w.alice, http.MethodPost, "/api/v1/enrollment-tokens/not-a-uuid/revoke", nil)
				expectStatus(t, res, http.StatusBadRequest, "invalid_request")
				expectOneEvent(t, w.alice, res.RequestID, "enrollment_token.revoked", "failure")
			}},
			{"wrong role", func(t *testing.T, w *auditWorld) {
				res := call(t, w.bob, http.MethodPost, "/api/v1/enrollment-tokens/"+createToken(t, w.alice, tokenOptions{}).Token.ID+"/revoke", nil)
				expectStatus(t, res, http.StatusForbidden, "forbidden")
				expectOneEvent(t, w.alice, res.RequestID, "enrollment_token.revoked", "denied")
			}},
			{"not found", func(t *testing.T, w *auditWorld) {
				res := call(t, w.alice, http.MethodPost, "/api/v1/enrollment-tokens/"+uuid.NewString()+"/revoke", nil)
				expectStatus(t, res, http.StatusNotFound, "not_found")
				expectOneEvent(t, w.alice, res.RequestID, "enrollment_token.revoked", "failure")
			}},
		},
		"POST /api/v1/devices/{id}/approve":            deviceAction("approve", "device.approved", pendingDevice, activeID),
		"POST /api/v1/devices/{id}/reject":             deviceAction("reject", "device.rejected", pendingDevice, activeID),
		"POST /api/v1/devices/{id}/release-quarantine": deviceAction("release-quarantine", "device.quarantine_released", quarantinedDevice, activeID),
		"POST /api/v1/devices/{id}/retire":             deviceAction("retire", "device.retired", activeID, pendingDevice),
		"POST /api/v1/devices/{id}/enforce":            enforceCases(),
		"PUT /api/v1/devices/{id}/groups": {
			{"success", func(t *testing.T, w *auditWorld) {
				res := call(t, w.alice, http.MethodPut, "/api/v1/devices/"+activeID(t, w)+"/groups",
					map[string]any{"device_group_ids": []string{createGroup(t, w.alice).id}})
				expectStatus(t, res, http.StatusOK, "")
				expectOneEvent(t, w.alice, res.RequestID, "device.groups_changed", "success")
			}},
			{"validation failure", func(t *testing.T, w *auditWorld) {
				res := call(t, w.alice, http.MethodPut, "/api/v1/devices/"+activeID(t, w)+"/groups",
					map[string]any{"device_group_ids": []string{uuid.NewString()}})
				expectStatus(t, res, http.StatusBadRequest, "invalid_request")
				expectOneEvent(t, w.alice, res.RequestID, "device.groups_changed", "failure")
			}},
			{"wrong role", func(t *testing.T, w *auditWorld) {
				res := call(t, w.bob, http.MethodPut, "/api/v1/devices/"+activeID(t, w)+"/groups", map[string]any{"device_group_ids": []string{}})
				expectStatus(t, res, http.StatusForbidden, "forbidden")
				expectOneEvent(t, w.alice, res.RequestID, "device.groups_changed", "denied")
			}},
			{"not found", func(t *testing.T, w *auditWorld) {
				res := call(t, w.alice, http.MethodPut, "/api/v1/devices/"+uuid.NewString()+"/groups", map[string]any{"device_group_ids": []string{}})
				expectStatus(t, res, http.StatusNotFound, "not_found")
				expectOneEvent(t, w.alice, res.RequestID, "device.groups_changed", "failure")
			}},
		},
		"POST /api/v1/devices/{id}/update-agent": {
			// The success case needs a running rollout; gate A6 (TestUpdateNow) records it exactly once.
			{"refused state", func(t *testing.T, w *auditWorld) {
				res := call(t, w.alice, http.MethodPost, "/api/v1/devices/"+pendingDevice(t, w)+"/update-agent", nil)
				expectStatus(t, res, http.StatusConflict, "invalid_state")
				expectOneEvent(t, w.alice, res.RequestID, "device.agent_update_requested", "failure")
			}},
			{"wrong role", func(t *testing.T, w *auditWorld) {
				res := call(t, w.bob, http.MethodPost, "/api/v1/devices/"+activeID(t, w)+"/update-agent", nil)
				expectStatus(t, res, http.StatusForbidden, "forbidden")
				expectOneEvent(t, w.alice, res.RequestID, "device.agent_update_requested", "denied")
			}},
			{"not found", func(t *testing.T, w *auditWorld) {
				res := call(t, w.alice, http.MethodPost, "/api/v1/devices/"+uuid.NewString()+"/update-agent", nil)
				expectStatus(t, res, http.StatusNotFound, "not_found")
				expectOneEvent(t, w.alice, res.RequestID, "device.agent_update_requested", "failure")
			}},
		},
		"PUT /api/v1/devices/{id}/owners": {
			{"success", func(t *testing.T, w *auditWorld) {
				res := call(t, w.alice, http.MethodPut, "/api/v1/devices/"+activeID(t, w)+"/owners", map[string]any{"user_ids": []string{}})
				expectStatus(t, res, http.StatusOK, "")
				expectOneEvent(t, w.alice, res.RequestID, "device.owners_changed", "success")
			}},
			{"validation failure", func(t *testing.T, w *auditWorld) {
				res := call(t, w.alice, http.MethodPut, "/api/v1/devices/"+activeID(t, w)+"/owners",
					map[string]any{"user_ids": []string{uuid.NewString()}})
				expectStatus(t, res, http.StatusBadRequest, "invalid_request")
				expectOneEvent(t, w.alice, res.RequestID, "device.owners_changed", "failure")
			}},
			{"wrong role", func(t *testing.T, w *auditWorld) {
				res := call(t, w.bob, http.MethodPut, "/api/v1/devices/"+activeID(t, w)+"/owners", map[string]any{"user_ids": []string{}})
				expectStatus(t, res, http.StatusForbidden, "forbidden")
				expectOneEvent(t, w.alice, res.RequestID, "device.owners_changed", "denied")
			}},
			{"not found", func(t *testing.T, w *auditWorld) {
				res := call(t, w.alice, http.MethodPut, "/api/v1/devices/"+uuid.NewString()+"/owners", map[string]any{"user_ids": []string{}})
				expectStatus(t, res, http.StatusNotFound, "not_found")
				expectOneEvent(t, w.alice, res.RequestID, "device.owners_changed", "failure")
			}},
		},
		"POST /api/v1/devices/{id}/hand-over": {
			{"success", func(t *testing.T, w *auditWorld) {
				id, hostname := handoverCaseDevice(t, w)
				res := call(t, w.alice, http.MethodPost, "/api/v1/devices/"+id+"/hand-over", handoverBody(hostname, nil))
				expectStatus(t, res, http.StatusOK, "")
				expectOneEvent(t, w.alice, res.RequestID, "device.handed_over", "success")
			}},
			{"wrong confirmation", func(t *testing.T, w *auditWorld) {
				id, _ := handoverCaseDevice(t, w)
				res := call(t, w.alice, http.MethodPost, "/api/v1/devices/"+id+"/hand-over", handoverBody("not-the-hostname", nil))
				expectStatus(t, res, http.StatusUnprocessableEntity, "invalid_request")
				expectOneEvent(t, w.alice, res.RequestID, "device.handed_over", "failure")
			}},
			{"wrong role", func(t *testing.T, w *auditWorld) {
				id, hostname := handoverCaseDevice(t, w)
				res := call(t, w.bob, http.MethodPost, "/api/v1/devices/"+id+"/hand-over", handoverBody(hostname, nil))
				expectStatus(t, res, http.StatusForbidden, "forbidden")
				expectOneEvent(t, w.alice, res.RequestID, "device.handed_over", "denied")
			}},
			{"not found", func(t *testing.T, w *auditWorld) {
				res := call(t, w.alice, http.MethodPost, "/api/v1/devices/"+uuid.NewString()+"/hand-over", handoverBody("x", nil))
				expectStatus(t, res, http.StatusNotFound, "not_found")
				expectOneEvent(t, w.alice, res.RequestID, "device.handed_over", "failure")
			}},
		},
		"PUT /api/v1/devices/{id}/handovers/{handover_id}/checklist": {
			{"success", func(t *testing.T, w *auditWorld) {
				id, hostname := handoverCaseDevice(t, w)
				handoverID := handOver(t, w.alice, id, hostname, nil)
				res := call(t, w.alice, http.MethodPut, handoverChecklistPath(id, handoverID), map[string]any{"boot_pin_changed": true, "previous_user_data_handled": false})
				expectStatus(t, res, http.StatusOK, "")
				expectOneEvent(t, w.alice, res.RequestID, "device.handover_checklist_changed", "success")
			}},
			{"wrong role", func(t *testing.T, w *auditWorld) {
				id, hostname := handoverCaseDevice(t, w)
				handoverID := handOver(t, w.alice, id, hostname, nil)
				res := call(t, w.bob, http.MethodPut, handoverChecklistPath(id, handoverID), map[string]any{"boot_pin_changed": true, "previous_user_data_handled": true})
				expectStatus(t, res, http.StatusForbidden, "forbidden")
				expectOneEvent(t, w.alice, res.RequestID, "device.handover_checklist_changed", "denied")
			}},
			{"not found", func(t *testing.T, w *auditWorld) {
				res := call(t, w.alice, http.MethodPut, handoverChecklistPath(activeID(t, w), uuid.NewString()),
					map[string]any{"boot_pin_changed": true, "previous_user_data_handled": true})
				expectStatus(t, res, http.StatusNotFound, "not_found")
				expectOneEvent(t, w.alice, res.RequestID, "device.handover_checklist_changed", "failure")
			}},
		},
		"PUT /api/v1/devices/{id}/name": {
			{"success", func(t *testing.T, w *auditWorld) {
				res := call(t, w.alice, http.MethodPut, "/api/v1/devices/"+activeID(t, w)+"/name", map[string]any{"name": "a3-" + uniqueSuffix()})
				expectStatus(t, res, http.StatusOK, "")
				expectOneEvent(t, w.alice, res.RequestID, "device.name_changed", "success")
			}},
			// "localhost" matches the schema pattern, so the use case refuses it inside the action runner.
			{"validation failure", func(t *testing.T, w *auditWorld) {
				res := call(t, w.alice, http.MethodPut, "/api/v1/devices/"+activeID(t, w)+"/name", map[string]any{"name": "localhost"})
				expectStatus(t, res, http.StatusBadRequest, "invalid_request")
				expectOneEvent(t, w.alice, res.RequestID, "device.name_changed", "failure")
			}},
			{"wrong role", func(t *testing.T, w *auditWorld) {
				res := call(t, w.bob, http.MethodPut, "/api/v1/devices/"+activeID(t, w)+"/name", map[string]any{"name": nil})
				expectStatus(t, res, http.StatusForbidden, "forbidden")
				expectOneEvent(t, w.alice, res.RequestID, "device.name_changed", "denied")
			}},
			{"not found", func(t *testing.T, w *auditWorld) {
				res := call(t, w.alice, http.MethodPut, "/api/v1/devices/"+uuid.NewString()+"/name", map[string]any{"name": nil})
				expectStatus(t, res, http.StatusNotFound, "not_found")
				expectOneEvent(t, w.alice, res.RequestID, "device.name_changed", "failure")
			}},
		},
		// Each case removes its own device; the cases that need a step-up sign in on their own, as for reveal.
		"POST /api/v1/devices/{id}/uninstall": {
			{"success", func(t *testing.T, w *auditWorld) {
				id, hostname := uninstallCaseDevice(t, w)
				res := call(t, steppedUpAdmin(t, w), http.MethodPost, uninstallPath(id), uninstallCaseBody(hostname))
				expectStatus(t, res, http.StatusOK, "")
				expectOneEvent(t, w.alice, res.RequestID, "device.uninstall_requested", "success")
			}},
			{"no step-up", func(t *testing.T, w *auditWorld) {
				id, hostname := uninstallCaseDevice(t, w)
				res := call(t, login(t, env.Alice), http.MethodPost, uninstallPath(id), uninstallCaseBody(hostname))
				expectStatus(t, res, http.StatusForbidden, "step_up_required")
				expectOneEvent(t, w.alice, res.RequestID, "device.uninstall_requested", "denied")
			}},
			{"wrong role", func(t *testing.T, w *auditWorld) {
				id, hostname := uninstallCaseDevice(t, w)
				res := call(t, w.bob, http.MethodPost, uninstallPath(id), uninstallCaseBody(hostname))
				expectStatus(t, res, http.StatusForbidden, "forbidden")
				expectOneEvent(t, w.alice, res.RequestID, "device.uninstall_requested", "denied")
			}},
			{"validation failure", func(t *testing.T, w *auditWorld) {
				id, _ := uninstallCaseDevice(t, w)
				res := call(t, steppedUpAdmin(t, w), http.MethodPost, uninstallPath(id), uninstallCaseBody("not-the-hostname"))
				expectStatus(t, res, http.StatusUnprocessableEntity, "invalid_request")
				expectOneEvent(t, w.alice, res.RequestID, "device.uninstall_requested", "failure")
			}},
			{"not found", func(t *testing.T, w *auditWorld) {
				res := call(t, steppedUpAdmin(t, w), http.MethodPost, uninstallPath(uuid.NewString()), uninstallCaseBody("x"))
				expectStatus(t, res, http.StatusNotFound, "not_found")
				expectOneEvent(t, w.alice, res.RequestID, "device.uninstall_requested", "failure")
			}},
			{"conflict", func(t *testing.T, w *auditWorld) {
				id, hostname := uninstallCaseDevice(t, w)
				admin := steppedUpAdmin(t, w)
				expectStatus(t, call(t, admin, http.MethodPost, uninstallPath(id), uninstallCaseBody(hostname)), http.StatusOK, "")
				res := call(t, admin, http.MethodPost, uninstallPath(id), uninstallCaseBody(hostname))
				expectStatus(t, res, http.StatusConflict, "invalid_state")
				expectOneEvent(t, w.alice, res.RequestID, "device.uninstall_requested", "failure")
			}},
		},
		"POST /api/v1/devices/{id}/uninstall/cancel": {
			{"success", func(t *testing.T, w *auditWorld) {
				id, hostname := uninstallCaseDevice(t, w)
				expectStatus(t, call(t, steppedUpAdmin(t, w), http.MethodPost, uninstallPath(id), uninstallCaseBody(hostname)), http.StatusOK, "")
				res := call(t, w.alice, http.MethodPost, uninstallPath(id)+"/cancel", nil)
				expectStatus(t, res, http.StatusOK, "")
				expectOneEvent(t, w.alice, res.RequestID, "device.uninstall_cancelled", "success")
			}},
			{"wrong role", func(t *testing.T, w *auditWorld) {
				id, _ := uninstallCaseDevice(t, w)
				res := call(t, w.bob, http.MethodPost, uninstallPath(id)+"/cancel", nil)
				expectStatus(t, res, http.StatusForbidden, "forbidden")
				expectOneEvent(t, w.alice, res.RequestID, "device.uninstall_cancelled", "denied")
			}},
			{"not found", func(t *testing.T, w *auditWorld) {
				res := call(t, w.alice, http.MethodPost, uninstallPath(uuid.NewString())+"/cancel", nil)
				expectStatus(t, res, http.StatusNotFound, "not_found")
				expectOneEvent(t, w.alice, res.RequestID, "device.uninstall_cancelled", "failure")
			}},
			{"conflict", func(t *testing.T, w *auditWorld) {
				id, _ := uninstallCaseDevice(t, w)
				res := call(t, w.alice, http.MethodPost, uninstallPath(id)+"/cancel", nil)
				expectStatus(t, res, http.StatusConflict, "invalid_state")
				expectOneEvent(t, w.alice, res.RequestID, "device.uninstall_cancelled", "failure")
			}},
		},
		"GET /api/v1/devices/{id}/uninstall/release-file": {
			{"success", func(t *testing.T, w *auditWorld) {
				id, hostname := uninstallCaseDevice(t, w)
				body := uninstallCaseBody(hostname)
				body["delivery"] = "release_file"
				expectStatus(t, call(t, steppedUpAdmin(t, w), http.MethodPost, uninstallPath(id), body), http.StatusOK, "")
				admin := steppedUpAdmin(t, w)
				var res env.Response
				// The worker stores the signed command when it publishes it; until then the download is 409.
				eventually(t, "release file stored", time.Minute, func() bool {
					res = call(t, admin, http.MethodGet, uninstallPath(id)+"/release-file", nil)
					return res.Status != http.StatusConflict
				})
				expectStatus(t, res, http.StatusOK, "")
				expectOneEvent(t, w.alice, res.RequestID, "device.release_file_downloaded", "success")
			}},
			{"no step-up", func(t *testing.T, w *auditWorld) {
				id, _ := uninstallCaseDevice(t, w)
				res := call(t, login(t, env.Alice), http.MethodGet, uninstallPath(id)+"/release-file", nil)
				expectStatus(t, res, http.StatusForbidden, "step_up_required")
				expectOneEvent(t, w.alice, res.RequestID, "device.release_file_downloaded", "denied")
			}},
			{"wrong role", func(t *testing.T, w *auditWorld) {
				id, _ := uninstallCaseDevice(t, w)
				res := call(t, w.bob, http.MethodGet, uninstallPath(id)+"/release-file", nil)
				expectStatus(t, res, http.StatusForbidden, "forbidden")
				expectOneEvent(t, w.alice, res.RequestID, "device.release_file_downloaded", "denied")
			}},
			{"not found", func(t *testing.T, w *auditWorld) {
				res := call(t, steppedUpAdmin(t, w), http.MethodGet, uninstallPath(uuid.NewString())+"/release-file", nil)
				expectStatus(t, res, http.StatusNotFound, "not_found")
				expectOneEvent(t, w.alice, res.RequestID, "device.release_file_downloaded", "failure")
			}},
			{"conflict", func(t *testing.T, w *auditWorld) {
				id, _ := uninstallCaseDevice(t, w)
				res := call(t, steppedUpAdmin(t, w), http.MethodGet, uninstallPath(id)+"/release-file", nil)
				expectStatus(t, res, http.StatusConflict, "invalid_state")
				expectOneEvent(t, w.alice, res.RequestID, "device.release_file_downloaded", "failure")
			}},
		},
		// In-place encryption (plan M8e decisions 7 and 8): the success and the cancel cases need a device whose health
		// reports an eligible disk (newConversionSim); a device without a disk report is not eligible (conflict).
		"POST /api/v1/devices/{id}/encrypt": {
			{"success", func(t *testing.T, w *auditWorld) {
				s := newConversionSim(t, w.alice, "ao-enc")
				res := call(t, steppedUpAdmin(t, w), http.MethodPost, s.path("/encrypt"), s.encryptBody())
				expectStatus(t, res, http.StatusOK, "")
				expectOneEvent(t, w.alice, res.RequestID, "device.encrypt_requested", "success")
			}},
			{"no step-up", func(t *testing.T, w *auditWorld) {
				id, hostname := uninstallCaseDevice(t, w)
				res := call(t, login(t, env.Alice), http.MethodPost, encryptPath(id), encryptCaseBody(hostname))
				expectStatus(t, res, http.StatusForbidden, "step_up_required")
				expectOneEvent(t, w.alice, res.RequestID, "device.encrypt_requested", "denied")
			}},
			{"wrong role", func(t *testing.T, w *auditWorld) {
				id, hostname := uninstallCaseDevice(t, w)
				res := call(t, w.bob, http.MethodPost, encryptPath(id), encryptCaseBody(hostname))
				expectStatus(t, res, http.StatusForbidden, "forbidden")
				expectOneEvent(t, w.alice, res.RequestID, "device.encrypt_requested", "denied")
			}},
			{"validation failure", func(t *testing.T, w *auditWorld) {
				id, _ := uninstallCaseDevice(t, w)
				res := call(t, steppedUpAdmin(t, w), http.MethodPost, encryptPath(id), encryptCaseBody("not-the-hostname"))
				expectStatus(t, res, http.StatusUnprocessableEntity, "invalid_request")
				expectOneEvent(t, w.alice, res.RequestID, "device.encrypt_requested", "failure")
			}},
			{"not found", func(t *testing.T, w *auditWorld) {
				res := call(t, steppedUpAdmin(t, w), http.MethodPost, encryptPath(uuid.NewString()), encryptCaseBody("x"))
				expectStatus(t, res, http.StatusNotFound, "not_found")
				expectOneEvent(t, w.alice, res.RequestID, "device.encrypt_requested", "failure")
			}},
			{"conflict", func(t *testing.T, w *auditWorld) {
				id, hostname := uninstallCaseDevice(t, w)
				res := call(t, steppedUpAdmin(t, w), http.MethodPost, encryptPath(id), encryptCaseBody(hostname))
				expectStatus(t, res, http.StatusConflict, "invalid_state")
				expectOneEvent(t, w.alice, res.RequestID, "device.encrypt_requested", "failure")
			}},
		},
		"POST /api/v1/devices/{id}/encrypt/cancel": {
			{"success", func(t *testing.T, w *auditWorld) {
				s := newConversionSim(t, w.alice, "ao-encc")
				admin := steppedUpAdmin(t, w)
				expectStatus(t, call(t, admin, http.MethodPost, s.path("/encrypt"), s.encryptBody()), http.StatusOK, "")
				res := call(t, admin, http.MethodPost, s.path("/encrypt/cancel"), s.cancelBody())
				expectStatus(t, res, http.StatusOK, "")
				expectOneEvent(t, w.alice, res.RequestID, "device.encrypt_cancelled", "success")
			}},
			{"no step-up", func(t *testing.T, w *auditWorld) {
				id, hostname := uninstallCaseDevice(t, w)
				res := call(t, login(t, env.Alice), http.MethodPost, encryptPath(id)+"/cancel", map[string]any{"confirm_hostname": hostname})
				expectStatus(t, res, http.StatusForbidden, "step_up_required")
				expectOneEvent(t, w.alice, res.RequestID, "device.encrypt_cancelled", "denied")
			}},
			{"wrong role", func(t *testing.T, w *auditWorld) {
				id, hostname := uninstallCaseDevice(t, w)
				res := call(t, w.bob, http.MethodPost, encryptPath(id)+"/cancel", map[string]any{"confirm_hostname": hostname})
				expectStatus(t, res, http.StatusForbidden, "forbidden")
				expectOneEvent(t, w.alice, res.RequestID, "device.encrypt_cancelled", "denied")
			}},
			{"validation failure", func(t *testing.T, w *auditWorld) {
				s := newConversionSim(t, w.alice, "ao-encv")
				admin := steppedUpAdmin(t, w)
				expectStatus(t, call(t, admin, http.MethodPost, s.path("/encrypt"), s.encryptBody()), http.StatusOK, "")
				res := call(t, admin, http.MethodPost, s.path("/encrypt/cancel"), map[string]any{"confirm_hostname": "not-the-hostname"})
				expectStatus(t, res, http.StatusUnprocessableEntity, "invalid_request")
				expectOneEvent(t, w.alice, res.RequestID, "device.encrypt_cancelled", "failure")
			}},
			{"not found", func(t *testing.T, w *auditWorld) {
				res := call(t, steppedUpAdmin(t, w), http.MethodPost, encryptPath(uuid.NewString())+"/cancel", map[string]any{"confirm_hostname": "x"})
				expectStatus(t, res, http.StatusNotFound, "not_found")
				expectOneEvent(t, w.alice, res.RequestID, "device.encrypt_cancelled", "failure")
			}},
			{"conflict", func(t *testing.T, w *auditWorld) {
				id, hostname := uninstallCaseDevice(t, w)
				res := call(t, steppedUpAdmin(t, w), http.MethodPost, encryptPath(id)+"/cancel", map[string]any{"confirm_hostname": hostname})
				expectStatus(t, res, http.StatusConflict, "invalid_state")
				expectOneEvent(t, w.alice, res.RequestID, "device.encrypt_cancelled", "failure")
			}},
		},
	}
	files := managedCases("/api/v1/managed-files", "managed_file",
		func() map[string]any {
			return map[string]any{"path": "/etc/paddock-gates/a3-" + uniqueSuffix() + ".conf", "content": "a3"}
		},
		map[string]any{"path": "/etc/sudoers.d/a3", "content": "a3"}, "path_not_allowed", http.StatusUnprocessableEntity)
	units := managedCases("/api/v1/managed-units", "managed_unit",
		func() map[string]any { return map[string]any{"unit": testUnit()} },
		map[string]any{"unit": "sshd.service"}, "unit_not_allowed", http.StatusUnprocessableEntity)
	for _, m := range []map[string][]auditCase{files, units, findingAuditCases()} {
		for k, v := range m {
			cases[k] = v
		}
	}
	return cases
}()
