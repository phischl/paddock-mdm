package acceptance

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/pkg/protocol"
	"github.com/phischl/paddock-mdm/test/acceptance/devicesim"
	"github.com/phischl/paddock-mdm/test/acceptance/internal/env"
)

// wgPeer is one row of GET …/peers.
type wgPeer struct {
	DeviceID             string  `json:"device_id"`
	Address              string  `json:"address"`
	PublicKey            *string `json:"public_key"`
	KeyEpoch             int64   `json:"key_epoch"`
	Status               string  `json:"status"`
	BlockingRevocationID *string `json:"blocking_revocation_id"`
}

func wgDeviceKey(b byte) string {
	return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32))
}

// reportWireGuardKey checks d in with a WireGuard key for profile (path …/wireguard-profiles/<id>), as the agent of
// PDK-1188 reports it in health.network with every check-in, until dev's row in the peer list satisfies cond. The
// worker materializes a device's heartbeat at most once per devicecache.HeartbeatInterval (60 s) and drops the
// coalesced ones with their keys, so a single check-in right after an earlier one can be swallowed; keep checking in.
func reportWireGuardKey(t *testing.T, p *env.Portal, d *devicesim.Device, profile, key string, epoch int64, cond func(wgPeer) bool) wgPeer {
	t.Helper()
	id := strings.TrimPrefix(profile, networkWireGuard+"/")
	health, err := json.Marshal(map[string]any{"reconcile": "ok",
		"network": protocol.NetworkHealth{WireGuard: []protocol.WireGuardKey{{ProfileID: id, PublicKey: key, KeyEpoch: epoch}}}})
	if err != nil {
		t.Fatal(err)
	}
	d.Health = health
	var found wgPeer
	checkinUntil(t, d, 2*time.Minute, func(protocol.CheckinResponse) bool {
		var ok bool
		found, ok = wgPeerRow(t, p, profile, d.DeviceID)
		return ok && cond(found)
	})
	return found
}

// wgPeerRow is dev's row in the peer list of profile, if it has one.
func wgPeerRow(t *testing.T, p *env.Portal, profile, dev string) (wgPeer, bool) {
	t.Helper()
	res := call(t, p, http.MethodGet, profile+"/peers?page_size=100", nil)
	expectStatus(t, res, http.StatusOK, "")
	var page struct{ Items []wgPeer }
	if err := res.JSON(&page); err != nil {
		t.Fatal(err)
	}
	for _, r := range page.Items {
		if r.DeviceID == dev {
			return r, true
		}
	}
	return wgPeer{}, false
}

// wgPeerOf polls the peer list of profile until dev's row satisfies cond.
func wgPeerOf(t *testing.T, p *env.Portal, profile, dev string, cond func(wgPeer) bool) wgPeer {
	t.Helper()
	var found wgPeer
	eventually(t, "peer "+dev, 2*time.Minute, func() bool {
		var ok bool
		found, ok = wgPeerRow(t, p, profile, dev)
		return ok && cond(found)
	})
	return found
}

// wgActivePeer enrolls a device, reports a key for profile and waits until its peer is active.
func wgActivePeer(t *testing.T, s stepper, profile string, key byte) *devicesim.Device {
	t.Helper()
	d := activeDevice(t, s.Portal, "", "wg-peer-"+uniqueSuffix())
	d.AgentVersion, d.SchemaVersions = networkAgent, []int{1, 2}
	reportWireGuardKey(t, s.Portal, d, profile, wgDeviceKey(key), 1, func(r wgPeer) bool { return r.Status == "active" })
	return d
}

// wireGuardPeerAuditCases are the cases of the WireGuard peer operations (plan M22 decisions 51 and 54, PDK-1345).
var wireGuardPeerAuditCases = map[string][]auditCase{
	"GET /api/v1/network/wireguard-profiles/{id}/peers/export": {
		{"success", func(t *testing.T, w *auditWorld) {
			s := adminStepper(adminUser(t, "a3-wg"))
			profile := newWireGuard(t, s)
			res := call(t, w.bob, http.MethodGet, profile+"/peers/export", nil)
			expectStatus(t, res, http.StatusOK, "")
			expectOneEvent(t, w.alice, res.RequestID, "network_profile.peers_exported", "success")
		}},
		{"not found", func(t *testing.T, w *auditWorld) {
			res := call(t, w.bob, http.MethodGet, networkWireGuard+"/"+uuid.NewString()+"/peers/export", nil)
			expectStatus(t, res, http.StatusNotFound, "not_found")
			expectOneEvent(t, w.alice, res.RequestID, "network_profile.peers_exported", "failure")
		}},
	},
	"POST /api/v1/network/wireguard-profiles/{id}/peers/{device_id}/revoke": wgPeerCases("network_profile.peer_revoked", "revoke",
		map[string]any{"reason": "acceptance"}),
	"POST /api/v1/network/wireguard-profiles/{id}/peers/{device_id}/reinstate": wgPeerCases("network_profile.peer_reinstated", "reinstate", nil),
	"POST /api/v1/network/wireguard-profiles/{id}/peers/{device_id}/rotate-key": wgPeerCases("network_profile.key_rotation_requested",
		"rotate-key", map[string]any{"immediate": false}),
	"POST /api/v1/devices/{id}/reinstate-vpn":                  reinstateVPNCases(),
	"POST /api/v1/network/wireguard-profiles/{id}/rotate-keys": rotateKeysCases(),
}

// wgPeerCases are the cases of an action on one peer: success (reinstate after a revoke), a device without a peer,
// an operator and a session without a step-up.
func wgPeerCases(code, verb string, body any) []auditCase {
	return []auditCase{
		{"success", func(t *testing.T, w *auditWorld) {
			s := adminStepper(adminUser(t, "a3-wg"))
			profile := newWireGuard(t, s)
			d := wgActivePeer(t, s, profile, 1)
			if verb == "reinstate" {
				s.stepUp(t)
				expectStatus(t, call(t, s.Portal, http.MethodPost, profile+"/peers/"+d.DeviceID+"/revoke",
					map[string]any{"reason": "acceptance"}), http.StatusOK, "")
			}
			s.stepUp(t)
			res := call(t, s.Portal, http.MethodPost, profile+"/peers/"+d.DeviceID+"/"+verb, body)
			expectStatus(t, res, http.StatusOK, "")
			expectOneEvent(t, w.alice, res.RequestID, code, "success")
		}},
		{"not found", func(t *testing.T, w *auditWorld) {
			s := adminStepper(adminUser(t, "a3-wg"))
			profile := newWireGuard(t, s)
			s.stepUp(t)
			res := call(t, s.Portal, http.MethodPost, profile+"/peers/"+uuid.NewString()+"/"+verb, body)
			expectStatus(t, res, http.StatusNotFound, "not_found")
			expectOneEvent(t, w.alice, res.RequestID, code, "failure")
		}},
		{"wrong role", func(t *testing.T, w *auditWorld) {
			res := call(t, w.bob, http.MethodPost, networkWireGuard+"/"+uuid.NewString()+"/peers/"+uuid.NewString()+"/"+verb, body)
			expectStatus(t, res, http.StatusForbidden, "forbidden")
			expectOneEvent(t, w.alice, res.RequestID, code, "denied")
		}},
		{"no step-up", func(t *testing.T, w *auditWorld) {
			res := call(t, login(t, env.Alice), http.MethodPost, networkWireGuard+"/"+uuid.NewString()+"/peers/"+uuid.NewString()+"/"+verb, body)
			expectStatus(t, res, http.StatusForbidden, "step_up_required")
			expectOneEvent(t, w.alice, res.RequestID, code, "denied")
		}},
	}
}

// rotateKeysCases are the audit-once cases of rotate-keys: success on a fresh profile, a missing profile, an operator
// and a session without a step-up. networkItemCases does not fit: its paths end at the profile, without the verb.
func rotateKeysCases() []auditCase {
	const code = "network_profile.key_rotation_requested"
	path := func(id string) string { return networkWireGuard + "/" + id + "/rotate-keys" }
	return []auditCase{
		{"success", func(t *testing.T, w *auditWorld) {
			s := adminStepper(adminUser(t, "a3-wg"))
			profile := newWireGuard(t, s)
			s.stepUp(t)
			res := call(t, s.Portal, http.MethodPost, profile+"/rotate-keys", nil)
			expectStatus(t, res, http.StatusOK, "")
			expectOneEvent(t, w.alice, res.RequestID, code, "success")
		}},
		{"not found", func(t *testing.T, w *auditWorld) {
			s := adminStepper(adminUser(t, "a3-wg"))
			s.stepUp(t)
			res := call(t, s.Portal, http.MethodPost, path(uuid.NewString()), nil)
			expectStatus(t, res, http.StatusNotFound, "not_found")
			expectOneEvent(t, w.alice, res.RequestID, code, "failure")
		}},
		{"wrong role", func(t *testing.T, w *auditWorld) {
			res := call(t, w.bob, http.MethodPost, path(uuid.NewString()), nil)
			expectStatus(t, res, http.StatusForbidden, "forbidden")
			expectOneEvent(t, w.alice, res.RequestID, code, "denied")
		}},
		{"no step-up", func(t *testing.T, w *auditWorld) {
			res := call(t, login(t, env.Alice), http.MethodPost, path(uuid.NewString()), nil)
			expectStatus(t, res, http.StatusForbidden, "step_up_required")
			expectOneEvent(t, w.alice, res.RequestID, code, "denied")
		}},
	}
}

// reinstateVPNCases are the audit-once cases of reinstate-vpn (decision 98): a device that nothing blocks (failure,
// invalid_state), an unknown device, an operator and a session without a step-up. Success is in TestWireGuardPeers.
func reinstateVPNCases() []auditCase {
	const code = "device.vpn_reinstated"
	return []auditCase{
		{"not blocked", func(t *testing.T, w *auditWorld) {
			s := adminStepper(adminUser(t, "a3-wg"))
			d := activeDevice(t, s.Portal, "", "wg-vpn-"+uniqueSuffix())
			s.stepUp(t)
			res := call(t, s.Portal, http.MethodPost, "/api/v1/devices/"+d.DeviceID+"/reinstate-vpn", nil)
			expectStatus(t, res, http.StatusConflict, "invalid_state")
			expectOneEvent(t, w.alice, res.RequestID, code, "failure")
		}},
		{"not found", func(t *testing.T, w *auditWorld) {
			s := adminStepper(adminUser(t, "a3-wg"))
			s.stepUp(t)
			res := call(t, s.Portal, http.MethodPost, "/api/v1/devices/"+uuid.NewString()+"/reinstate-vpn", nil)
			expectStatus(t, res, http.StatusNotFound, "not_found")
			expectOneEvent(t, w.alice, res.RequestID, code, "failure")
		}},
		{"wrong role", func(t *testing.T, w *auditWorld) {
			res := call(t, w.bob, http.MethodPost, "/api/v1/devices/"+uuid.NewString()+"/reinstate-vpn", nil)
			expectStatus(t, res, http.StatusForbidden, "forbidden")
			expectOneEvent(t, w.alice, res.RequestID, code, "denied")
		}},
		{"no step-up", func(t *testing.T, w *auditWorld) {
			res := call(t, login(t, env.Alice), http.MethodPost, "/api/v1/devices/"+uuid.NewString()+"/reinstate-vpn", nil)
			expectStatus(t, res, http.StatusForbidden, "step_up_required")
			expectOneEvent(t, w.alice, res.RequestID, code, "denied")
		}},
	}
}

// TestWireGuardPeers is the gate of PDK-1345 (plan M22 §3.5a): a device's reported key becomes a peer with an
// address; an org_auditor API token fetches the list for the gateway with a strong ETag and gets 304 for it, reads
// the peer list and is forbidden every action; a revoke takes the peer out of the next fetch and makes the profile's
// gateway_current false until the next fetch; a reinstate raises the epoch; a hand-over without rotate_vpn_keys
// renews the key (the field defaults to true); a Lock blocks the device until reinstate-vpn (wgLockCases); another
// organization finds nothing.
func TestWireGuardPeers(t *testing.T) {
	u := adminUser(t, "wg-admin")
	admin := adminStepper(u)
	profile := newWireGuard(t, admin)
	d := wgActivePeer(t, admin, profile, 7)
	peer := wgPeerOf(t, admin.Portal, profile, d.DeviceID, func(r wgPeer) bool { return r.Status == "active" })
	if peer.Address != "10.77.0.2" || peer.PublicKey == nil || *peer.PublicKey != wgDeviceKey(7) {
		t.Fatalf("peer %+v", peer)
	}

	token := createAPIToken(t, admin.Portal, u.username, "org_auditor")
	gateway := tokenPortal(t, token.Secret)
	res := call(t, gateway, http.MethodGet, profile+"/peers/export", nil)
	expectStatus(t, res, http.StatusOK, "")
	sum := sha256.Sum256(res.Body)
	etag := `"` + hex.EncodeToString(sum[:]) + `"`
	if res.Header.Get("ETag") != etag || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/plain") ||
		!strings.Contains(string(res.Body), "PublicKey = "+wgDeviceKey(7)+"\nAllowedIPs = 10.77.0.2/32\n") {
		t.Fatalf("export ETag %q, body %s", res.Header.Get("ETag"), res.Body)
	}
	if bytes.Contains(bytes.ToLower(res.Body), []byte("presharedkey")) {
		t.Fatal("the export holds a preshared key")
	}
	notModified := doWithHeader(t, gateway, profile+"/peers/export", "If-None-Match", etag)
	if notModified.Status != http.StatusNotModified || len(notModified.Body) != 0 {
		t.Fatalf("If-None-Match: HTTP %d", notModified.Status)
	}
	expectStatus(t, call(t, gateway, http.MethodGet, profile+"/peers", nil), http.StatusOK, "")
	for _, verb := range []string{"revoke", "reinstate", "rotate-key"} {
		expectStatus(t, call(t, gateway, http.MethodPost, profile+"/peers/"+d.DeviceID+"/"+verb, map[string]any{"reason": "x"}),
			http.StatusForbidden, "")
	}
	expectStatus(t, call(t, gateway, http.MethodPost, profile+"/rotate-keys", nil), http.StatusForbidden, "")

	current := func() bool {
		res := call(t, admin.Portal, http.MethodGet, profile, nil)
		expectStatus(t, res, http.StatusOK, "")
		var p struct {
			GatewayCurrent bool `json:"gateway_current"`
		}
		if err := res.JSON(&p); err != nil {
			t.Fatal(err)
		}
		return p.GatewayCurrent
	}
	if !current() {
		t.Fatal("gateway_current false after the export")
	}
	admin.stepUp(t)
	expectStatus(t, call(t, admin.Portal, http.MethodPost, profile+"/peers/"+d.DeviceID+"/revoke", map[string]any{"reason": "gate"}),
		http.StatusOK, "")
	if current() {
		t.Fatal("gateway_current true after a revoke")
	}
	if body := exportBody(t, gateway, profile); strings.Contains(body, wgDeviceKey(7)) || !current() {
		t.Fatalf("after the revoke: body %s", body)
	}

	admin.stepUp(t)
	res = call(t, admin.Portal, http.MethodPost, profile+"/peers/"+d.DeviceID+"/reinstate", nil)
	expectStatus(t, res, http.StatusOK, "")
	var reinstated wgPeer
	if err := res.JSON(&reinstated); err != nil || reinstated.KeyEpoch != 2 || reinstated.Status != "awaiting_key" {
		t.Fatalf("reinstate %+v, %v", reinstated, err)
	}
	reportWireGuardKey(t, admin.Portal, d, profile, wgDeviceKey(8), 2, func(r wgPeer) bool {
		return r.Status == "active" && *r.PublicKey == wgDeviceKey(8)
	})

	// A hand-over without rotate_vpn_keys renews the device's key (the field defaults to true, decision 55).
	res = call(t, admin.Portal, http.MethodGet, "/api/v1/devices/"+d.DeviceID, nil)
	expectStatus(t, res, http.StatusOK, "")
	var device struct {
		Hostname string `json:"hostname"`
	}
	if err := res.JSON(&device); err != nil {
		t.Fatal(err)
	}
	res = call(t, admin.Portal, http.MethodPost, "/api/v1/devices/"+d.DeviceID+"/hand-over", map[string]any{
		"new_owner_ids": []string{}, "reason": "wireguard gate hand-over", "confirm_hostname": device.Hostname,
		"move_login_assignments": false, "rotate_local_admin": false})
	expectStatus(t, res, http.StatusOK, "")
	var handover struct {
		RotatedVPNKeys bool `json:"rotated_vpn_keys"`
	}
	if err := res.JSON(&handover); err != nil || !handover.RotatedVPNKeys {
		t.Fatalf("hand-over without rotate_vpn_keys: %s", res.Body)
	}
	renewed := wgPeerOf(t, admin.Portal, profile, d.DeviceID, func(r wgPeer) bool { return r.Status == "awaiting_key" })
	if renewed.KeyEpoch != 3 || renewed.PublicKey != nil {
		t.Fatalf("after the hand-over: %+v", renewed)
	}
	if strings.Contains(exportBody(t, gateway, profile), wgDeviceKey(8)) {
		t.Fatal("the export kept the key the hand-over retired")
	}

	wgRotationCases(t, admin, gateway, profile)
	wgCancelledRequest(t, admin, gateway, profile)
	wgLockCases(t, admin, gateway, profile, d, device.Hostname)

	other := login(t, env.Carol)
	expectStatus(t, call(t, other, http.MethodGet, profile+"/peers/export", nil), http.StatusNotFound, "not_found")
	expectStatus(t, call(t, other, http.MethodGet, profile+"/peers", nil), http.StatusNotFound, "not_found")
}

// wgLockCases is decision 98 at the API: a finished Lock (recorded with a requested_at an hour behind, as from a slow
// API host) blocks the device in the export, the peer list and the device detail; reinstate-vpn clears it once,
// answers 409 when nothing blocks, and the device returns with a new key; a Lock requested through the API blocks again
// and reinstate-vpn answers 409 while it is under way.
func wgLockCases(t *testing.T, admin stepper, gateway *env.Portal, profile string, d *devicesim.Device, hostname string) {
	t.Helper()
	reportWireGuardKey(t, admin.Portal, d, profile, wgDeviceKey(9), 3, func(r wgPeer) bool { return r.Status == "active" })
	db := ownerDB(t)
	ctx := testContext(t, time.Minute)
	finished := uuid.Must(uuid.NewV7()).String()
	if _, err := db.Exec(ctx, `INSERT INTO revocation_request (id, organization_id, device_id, action, status, requested_by, requested_at, reason)
		SELECT $1, organization_id, id, 'lock', 'expired', $3, now() - interval '1 hour', 'wireguard gate' FROM device WHERE id = $2`,
		finished, d.DeviceID, uuid.NewString()); err != nil {
		t.Fatal(err)
	}
	blocking := func() *string {
		var detail struct {
			VPNBlockingRevocationID *string `json:"vpn_blocking_revocation_id"`
		}
		if err := call(t, admin.Portal, http.MethodGet, "/api/v1/devices/"+d.DeviceID, nil).JSON(&detail); err != nil {
			t.Fatal(err)
		}
		return detail.VPNBlockingRevocationID
	}
	if strings.Contains(exportBody(t, gateway, profile), wgDeviceKey(9)) {
		t.Fatal("an expired Lock left the device in the export")
	}
	wgPeerOf(t, admin.Portal, profile, d.DeviceID, func(r wgPeer) bool {
		return r.Status == "lock_requested" && r.BlockingRevocationID != nil && *r.BlockingRevocationID == finished
	})
	if b := blocking(); b == nil || *b != finished {
		t.Fatalf("vpn_blocking_revocation_id %v, want %s", b, finished)
	}

	reinstate := "/api/v1/devices/" + d.DeviceID + "/reinstate-vpn"
	expectStatus(t, call(t, gateway, http.MethodPost, reinstate, nil), http.StatusForbidden, "")
	admin.stepUp(t)
	res := call(t, admin.Portal, http.MethodPost, reinstate, nil)
	expectStatus(t, res, http.StatusOK, "")
	var cleared struct{ Cleared, Peers int }
	if err := res.JSON(&cleared); err != nil || cleared.Cleared != 1 || cleared.Peers != 1 {
		t.Fatalf("reinstate-vpn %s, %v", res.Body, err)
	}
	expectOneEvent(t, admin.Portal, res.RequestID, "device.vpn_reinstated", "success")
	if b := blocking(); b != nil {
		t.Fatalf("still blocked by %s", *b)
	}
	admin.stepUp(t)
	expectStatus(t, call(t, admin.Portal, http.MethodPost, reinstate, nil), http.StatusConflict, "invalid_state")
	reportWireGuardKey(t, admin.Portal, d, profile, wgDeviceKey(10), 4, func(r wgPeer) bool {
		return r.Status == "active" && *r.PublicKey == wgDeviceKey(10)
	})
	// A profile created after the clear admits the device (decision 98): the clear is per device, not per profile.
	later := newWireGuard(t, admin)
	reportWireGuardKey(t, admin.Portal, d, later, wgDeviceKey(13), 1, func(r wgPeer) bool {
		return r.Status == "active" && *r.PublicKey == wgDeviceKey(13)
	})

	admin.stepUp(t)
	res = call(t, admin.Portal, http.MethodPost, "/api/v1/devices/"+d.DeviceID+"/lock",
		map[string]any{"confirm_hostname": hostname, "reason": "wireguard gate"})
	expectStatus(t, res, http.StatusCreated, "")
	for p, key := range map[string]string{profile: wgDeviceKey(10), later: wgDeviceKey(13)} {
		if strings.Contains(exportBody(t, gateway, p), key) {
			t.Fatalf("a Lock requested after reinstate-vpn did not block %s", p)
		}
	}
	admin.stepUp(t)
	expectStatus(t, call(t, admin.Portal, http.MethodPost, reinstate, nil), http.StatusConflict, "invalid_state")
}

// wgRotationCases is decision 54's rotate-key on a device of its own: without immediate the old key stays in the
// gateway's list until the new one arrives; with immediate it leaves the list at once. Each raises the epoch, and the
// new key replaces the old one in the list.
func wgRotationCases(t *testing.T, admin stepper, gateway *env.Portal, profile string) {
	t.Helper()
	d := wgActivePeer(t, admin, profile, 20)
	export := func() string { return exportBody(t, gateway, profile) }
	rotate := func(immediate bool) wgPeer {
		admin.stepUp(t)
		res := call(t, admin.Portal, http.MethodPost, profile+"/peers/"+d.DeviceID+"/rotate-key", map[string]any{"immediate": immediate})
		expectStatus(t, res, http.StatusOK, "")
		var p wgPeer
		if err := res.JSON(&p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if p := rotate(false); p.KeyEpoch != 2 || !strings.Contains(export(), wgDeviceKey(20)) {
		t.Fatalf("rotation without immediate: %+v; the old key must stay in the export until the new one arrives", p)
	}
	reportWireGuardKey(t, admin.Portal, d, profile, wgDeviceKey(21), 2, func(r wgPeer) bool {
		return r.Status == "active" && *r.PublicKey == wgDeviceKey(21)
	})
	if body := export(); strings.Contains(body, wgDeviceKey(20)) || !strings.Contains(body, wgDeviceKey(21)) {
		t.Fatalf("after the new key arrived: %s", body)
	}
	if p := rotate(true); p.KeyEpoch != 3 || strings.Contains(export(), wgDeviceKey(21)) {
		t.Fatalf("rotation with immediate: %+v; the old key must leave the export at once", p)
	}
	reportWireGuardKey(t, admin.Portal, d, profile, wgDeviceKey(22), 3, func(r wgPeer) bool {
		return r.Status == "active" && *r.PublicKey == wgDeviceKey(22)
	})
}

// wgCancelledRequest is decision 58 for a request that never finishes: a Destroy takes the device out of the list
// from the moment it is recorded, before any approval or delivery, and the requester's cancellation brings it back
// with the key it had, without reinstate-vpn. A Destroy waits for a second administrator, so it is never issued here.
func wgCancelledRequest(t *testing.T, admin stepper, gateway *env.Portal, profile string) {
	t.Helper()
	d := wgActivePeer(t, admin, profile, 30)
	res := call(t, admin.Portal, http.MethodGet, "/api/v1/devices/"+d.DeviceID, nil)
	expectStatus(t, res, http.StatusOK, "")
	var device struct {
		Hostname string `json:"hostname"`
	}
	if err := res.JSON(&device); err != nil {
		t.Fatal(err)
	}
	admin.stepUp(t)
	res = call(t, admin.Portal, http.MethodPost, "/api/v1/devices/"+d.DeviceID+"/destroy",
		map[string]any{"confirm_hostname": device.Hostname, "reason": "wireguard gate"})
	expectStatus(t, res, http.StatusCreated, "")
	request := responseID(t, res).String()
	if strings.Contains(exportBody(t, gateway, profile), wgDeviceKey(30)) {
		t.Fatal("a recorded Destroy request left the device in the export")
	}
	wgPeerOf(t, admin.Portal, profile, d.DeviceID, func(r wgPeer) bool { return r.Status == "lock_requested" })
	admin.stepUp(t)
	expectStatus(t, call(t, admin.Portal, http.MethodPost, "/api/v1/revocation-requests/"+request+"/cancel",
		map[string]any{"confirm_hostname": device.Hostname}), http.StatusOK, "")
	if !strings.Contains(exportBody(t, gateway, profile), wgDeviceKey(30)) {
		t.Fatal("the cancelled request did not bring the device back with its key")
	}
	if p, _ := wgPeerRow(t, admin.Portal, profile, d.DeviceID); p.Status != "active" || p.KeyEpoch != 1 {
		t.Fatalf("peer after the cancellation %+v, want active with its epoch", p)
	}
}

// exportBody fetches profile's list for the gateway and requires 200: an error body contains no key, so a check that a
// key is absent would pass on any failure.
func exportBody(t *testing.T, gateway *env.Portal, profile string) string {
	t.Helper()
	res := call(t, gateway, http.MethodGet, profile+"/peers/export", nil)
	expectStatus(t, res, http.StatusOK, "")
	return string(res.Body)
}

// doWithHeader sends a GET with one extra header.
func doWithHeader(t *testing.T, p *env.Portal, path, header, value string) env.Response {
	t.Helper()
	client := *p.Client
	base := client.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	client.Transport = headerTransport{base: base, header: header, value: value}
	q := &env.Portal{User: p.User, Client: &client}
	return call(t, q, http.MethodGet, path, nil)
}

type headerTransport struct {
	base          http.RoundTripper
	header, value string
}

func (h headerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set(h.header, h.value)
	return h.base.RoundTrip(r)
}

// listContractWireGuard is a WireGuard profile of acme with two active peers, the parent of the peer list in
// TestListContract; it returns the profile's ID.
func listContractWireGuard(t *testing.T) string {
	t.Helper()
	s := adminStepper(adminUser(t, "list-wg"))
	profile := newWireGuard(t, s)
	wgActivePeer(t, s, profile, 3)
	wgActivePeer(t, s, profile, 4)
	return strings.TrimPrefix(profile, networkWireGuard+"/")
}
