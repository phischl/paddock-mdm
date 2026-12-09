package acceptance

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/phischl/paddock-mdm/pkg/command"
	"github.com/phischl/paddock-mdm/pkg/dsse"
	"github.com/phischl/paddock-mdm/test/acceptance/internal/env"
)

// TestReleaseFile is the release-file gate of plan M20 §8 (decisions 35–37, ADR 0059 decision 3): an uninstall
// requested with delivery release_file is offered as a signed release file; the download needs an organization
// administrator with a step-up (an API token and another organization are refused), every download is audited with
// the command ID, a device without such an uninstall answers 409, and a cancelled request no longer serves its file.
func TestReleaseFile(t *testing.T) {
	alice := login(t, env.Alice)
	admin := adminUser(t, "releasefile")
	hostname := "rf-" + uniqueSuffix()
	d := activeDevice(t, alice, "", hostname)
	hostname = getDevice(t, alice, d.DeviceID).Hostname
	path := "/api/v1/devices/" + d.DeviceID + "/uninstall"
	download := path + "/release-file"
	steppedUp := func(method, target string, body any) env.Response {
		t.Helper()
		admin.stepUp(t)
		return call(t, admin.Portal, method, target, body)
	}

	res := steppedUp(http.MethodGet, download, nil)
	expectStatus(t, res, http.StatusConflict, "invalid_state")
	expectOneEvent(t, alice, res.RequestID, "device.release_file_downloaded", "failure")

	res = steppedUp(http.MethodPost, path, uninstallBody(d, hostname, "leave", map[string]any{"delivery": "release_file"}))
	expectStatus(t, res, http.StatusOK, "")
	ev := expectOneEvent(t, alice, res.RequestID, "device.uninstall_requested", "success")
	commandID, _ := ev.Params["command_id"].(string)
	if ev.Params["delivery"] != "release_file" || commandID == "" {
		t.Fatalf("uninstall params %v", ev.Params)
	}
	var dev struct {
		Uninstall *struct {
			Delivery string `json:"delivery"`
		} `json:"uninstall"`
	}
	if err := call(t, alice, http.MethodGet, "/api/v1/devices/"+d.DeviceID, nil).JSON(&dev); err != nil ||
		dev.Uninstall == nil || dev.Uninstall.Delivery != "release_file" {
		t.Fatalf("device uninstall %+v (%v)", dev.Uninstall, err)
	}

	expectStatus(t, call(t, withoutStepUp(t, admin), http.MethodGet, download, nil), http.StatusForbidden, "step_up_required")
	token := createAPIToken(t, alice, env.Alice, "org_admin")
	expectStatus(t, call(t, tokenPortal(t, token.Secret), http.MethodGet, download, nil), http.StatusForbidden, "step_up_required")
	// Without a step-up every id gets the same 403, so nothing leaks; the 404 rule is asserted for a stepped-up caller.
	expectStatus(t, call(t, login(t, env.Carol), http.MethodGet, download, nil), http.StatusForbidden, "step_up_required")
	carol := login(t, env.Carol)
	stepUp(t, carol, env.Carol, true)
	expectStatus(t, call(t, carol, http.MethodGet, download, nil), http.StatusNotFound, "not_found")
	expectStatus(t, call(t, login(t, env.Bob), http.MethodGet, download, nil), http.StatusForbidden, "")

	// The worker stores the signed command when it publishes it; until then the download is 409.
	var file command.ReleaseFile
	eventually(t, "release file stored", time.Minute, func() bool {
		res = steppedUp(http.MethodGet, download, nil)
		if res.Status == http.StatusConflict {
			return false
		}
		expectStatus(t, res, http.StatusOK, "")
		return true
	})
	if err := json.Unmarshal(res.Body, &file); err != nil {
		t.Fatalf("release file %s: %v", res.Body, err)
	}
	if file.PaddockRelease != 1 || file.DeviceID != d.DeviceID || file.Hostname != hostname || time.Until(file.ExpiresAt) < 6*24*time.Hour {
		t.Fatalf("release file %+v", file)
	}
	if cd := res.Header.Get("Content-Disposition"); !strings.HasPrefix(cd, "attachment") || !strings.Contains(cd, "paddock-release-"+hostname+".json") {
		t.Fatalf("Content-Disposition %q", cd)
	}
	envelope, payload, err := dsse.Decode(file.Command)
	if err != nil || envelope.PayloadType != command.PayloadType {
		t.Fatalf("envelope: %v", err)
	}
	var cmd command.Command
	if err := json.Unmarshal(payload, &cmd); err != nil || cmd.CommandID != commandID || cmd.DeviceID != d.DeviceID ||
		cmd.Type != command.TypeUninstall || !strings.Contains(string(cmd.Params), `"delivery":"release_file"`) {
		t.Fatalf("signed command %+v (%v)", cmd, err)
	}
	ev = expectOneEvent(t, alice, res.RequestID, "device.release_file_downloaded", "success")
	if len(ev.Params) != 3 || ev.Params["command_id"] != commandID || ev.Params["hostname"] != hostname ||
		ev.Params["expires_at"] != file.ExpiresAt.UTC().Format(time.RFC3339) {
		t.Fatalf("download params %v", ev.Params)
	}

	res = call(t, admin.Portal, http.MethodPost, path+"/cancel", nil)
	expectStatus(t, res, http.StatusOK, "")
	expectStatus(t, steppedUp(http.MethodGet, download, nil), http.StatusConflict, "invalid_state")
}
