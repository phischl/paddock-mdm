package acceptance

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"maps"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/pkg/secretbox"
	"github.com/phischl/paddock-mdm/test/acceptance/devicesim"
	"github.com/phischl/paddock-mdm/test/acceptance/internal/env"
)

const (
	networkCAs       = "/api/v1/network/ca-certificates"
	networkWiFi      = "/api/v1/network/wifi-profiles"
	networkWireGuard = "/api/v1/network/wireguard-profiles"
	// gateWGPublic is the gateway's public WireGuard value of the gates: 32 bytes, standard base64.
	gateWGPublic = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
	// networkAgent is the first agent release that receives the network section (plan M22 decision 29).
	networkAgent = "0.1.0-alpha.13"
)

// gateCAPEM is a fresh self-signed certificate in PEM form, a CA when isCA.
func gateCAPEM(t *testing.T, isCA bool) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "gate"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), BasicConstraintsValid: true, IsCA: isCA}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func networkName(prefix string) string { return prefix + "-" + strings.ToLower(uniqueSuffix()) }

func caBody(t *testing.T, prefix string) map[string]any {
	return map[string]any{"name": networkName(prefix), "pem": gateCAPEM(t, true)}
}

func wireGuardBody(prefix string) map[string]any {
	return map[string]any{"name": networkName(prefix), "address_pool": "10.77.0.0/24",
		"peer": map[string]any{"public_key": gateWGPublic, "endpoint": "vpn.example.org:51820", "allowed_ips": []string{"10.0.0.0/8"}}}
}

func eapBody(prefix, ca string) map[string]any {
	return map[string]any{"name": networkName(prefix), "ssid": "Gate", "security": "wpa_eap",
		"eap": map[string]any{"method": "peap", "ca_certificate_id": ca, "domain_suffix_match": "radius.example.org"}}
}

// createNetwork creates a profile with a stepped-up session and deletes it when the test ends; it returns its path.
func createNetwork(t *testing.T, s stepper, collection string, body any) string {
	t.Helper()
	s.stepUp(t)
	res := call(t, s.Portal, http.MethodPost, collection, body)
	expectStatus(t, res, http.StatusCreated, "")
	path := collection + "/" + responseID(t, res).String()
	deleteSourceOnCleanup(t, s.Portal, s.stepUp, path)
	return path
}

// networkItemCases are the cases of a privileged operation on one network profile: success on a fresh profile, a
// missing profile, an operator and a session without a step-up.
func networkItemCases(code, collection, method string, success int, create func(t *testing.T, s stepper) string,
	body func(t *testing.T) any) []auditCase {
	return []auditCase{
		{"success", func(t *testing.T, w *auditWorld) {
			s := adminStepper(adminUser(t, "a3-net"))
			// The body's own references are created first, so their cleanup runs after the profile's.
			b := body(t)
			path := create(t, s)
			s.stepUp(t)
			res := call(t, s.Portal, method, path, b)
			expectStatus(t, res, success, "")
			expectOneEvent(t, w.alice, res.RequestID, code, "success")
		}},
		{"not found", func(t *testing.T, w *auditWorld) {
			s := adminStepper(adminUser(t, "a3-net"))
			res := call(t, s.Portal, method, collection+"/"+uuid.NewString(), body(t))
			expectStatus(t, res, http.StatusNotFound, "not_found")
			expectOneEvent(t, w.alice, res.RequestID, code, "failure")
		}},
		{"wrong role", func(t *testing.T, w *auditWorld) {
			res := call(t, w.bob, method, collection+"/"+uuid.NewString(), body(t))
			expectStatus(t, res, http.StatusForbidden, "forbidden")
			expectOneEvent(t, w.alice, res.RequestID, code, "denied")
		}},
		{"no step-up", func(t *testing.T, w *auditWorld) {
			res := call(t, login(t, env.Alice), method, collection+"/"+uuid.NewString(), body(t))
			expectStatus(t, res, http.StatusForbidden, "step_up_required")
			expectOneEvent(t, w.alice, res.RequestID, code, "denied")
		}},
	}
}

// networkCreateCases are the cases of creating a network profile: success, a refused body, an operator and a
// session without a step-up.
func networkCreateCases(collection string, valid, invalid func(t *testing.T) any) []auditCase {
	return []auditCase{
		{"success", func(t *testing.T, w *auditWorld) {
			s := adminStepper(adminUser(t, "a3-net"))
			s.stepUp(t)
			res := call(t, s.Portal, http.MethodPost, collection, valid(t))
			expectStatus(t, res, http.StatusCreated, "")
			deleteSourceOnCleanup(t, s.Portal, s.stepUp, collection+"/"+responseID(t, res).String())
			expectOneEvent(t, w.alice, res.RequestID, "network_profile.created", "success")
		}},
		{"invalid", func(t *testing.T, w *auditWorld) {
			s := adminStepper(adminUser(t, "a3-net"))
			s.stepUp(t)
			res := call(t, s.Portal, http.MethodPost, collection, invalid(t))
			expectStatus(t, res, http.StatusUnprocessableEntity, "invalid_request")
			expectOneEvent(t, w.alice, res.RequestID, "network_profile.created", "failure")
		}},
		{"wrong role", func(t *testing.T, w *auditWorld) {
			res := call(t, w.bob, http.MethodPost, collection, valid(t))
			expectStatus(t, res, http.StatusForbidden, "forbidden")
			expectOneEvent(t, w.alice, res.RequestID, "network_profile.created", "denied")
		}},
		{"unknown field", func(t *testing.T, w *auditWorld) {
			s := adminStepper(adminUser(t, "a3-net"))
			body := valid(t).(map[string]any)
			body["unexpected_field"] = "x"
			s.stepUp(t)
			res := call(t, s.Portal, http.MethodPost, collection, body)
			expectStatus(t, res, http.StatusUnprocessableEntity, "invalid_request")
			expectOneEvent(t, w.alice, res.RequestID, "network_profile.created", "failure")
		}},
		{"wrong role with an unknown field", func(t *testing.T, w *auditWorld) {
			body := valid(t).(map[string]any)
			body["unexpected_field"] = "x"
			res := call(t, w.bob, http.MethodPost, collection, body)
			expectStatus(t, res, http.StatusForbidden, "forbidden")
			expectOneEvent(t, w.alice, res.RequestID, "network_profile.created", "denied")
		}},
		{"no step-up", func(t *testing.T, w *auditWorld) {
			res := call(t, login(t, env.Alice), http.MethodPost, collection, valid(t))
			expectStatus(t, res, http.StatusForbidden, "step_up_required")
			expectOneEvent(t, w.alice, res.RequestID, "network_profile.created", "denied")
		}},
	}
}

func newCA(t *testing.T, s stepper) string {
	return createNetwork(t, s, networkCAs, caBody(t, "a3-ca"))
}

func newEAP(t *testing.T, s stepper) string {
	ca := strings.TrimPrefix(newCA(t, s), networkCAs+"/")
	return createNetwork(t, s, networkWiFi, eapBody("a3-wifi", ca))
}

// deleteSecretOnCleanup deletes a configuration secret when the test ends. The profiles that name it are deleted
// before it (cleanups run in reverse order), but the devices' published configuration keeps naming it until they are
// compiled without it, and until then the delete is refused with 409 in_use (plan M22 decision 89a). So a refusal
// is retried until that recompile, and any other answer, or an in_use that outlasts it, fails the test.
func deleteSecretOnCleanup(t *testing.T, s stepper, path string) {
	t.Helper()
	t.Cleanup(func() {
		var res env.Response
		for deadline := time.Now().Add(2 * time.Minute); ; time.Sleep(2 * time.Second) {
			s.stepUp(t)
			res = call(t, s.Portal, http.MethodDelete, path, nil)
			if res.Status != http.StatusConflict || res.ProblemCode() != "in_use" || time.Now().After(deadline) {
				break
			}
		}
		if res.Status != http.StatusNoContent && res.Status != http.StatusNotFound {
			t.Errorf("cleanup: DELETE %s: HTTP %d %s", path, res.Status, res.Body)
		}
	})
}

// gateCAID creates a CA certificate with a fresh administrator and returns its ID; it is deleted when the test ends.
func gateCAID(t *testing.T) string {
	return strings.TrimPrefix(newCA(t, adminStepper(adminUser(t, "a3-net"))), networkCAs+"/")
}

// gateSecretID creates a configuration secret with a fresh administrator and returns its ID; it is deleted when the
// test ends.
func gateSecretID(t *testing.T) string {
	t.Helper()
	s := adminStepper(adminUser(t, "a3-net"))
	s.stepUp(t)
	res := call(t, s.Portal, http.MethodPost, "/api/v1/config-secrets",
		map[string]any{"name": networkName("a3-psk"), "value": base64.StdEncoding.EncodeToString([]byte("a3-gate-value"))})
	expectStatus(t, res, http.StatusCreated, "")
	id := responseID(t, res).String()
	deleteSecretOnCleanup(t, s, "/api/v1/config-secrets/"+id)
	return id
}

func newWireGuard(t *testing.T, s stepper) string {
	return createNetwork(t, s, networkWireGuard, wireGuardBody("a3-wg"))
}

// networkAuditCases are the cases of the network profile operations (plan M22 decision 26, PDK-1187).
var networkAuditCases = map[string][]auditCase{
	"POST /api/v1/network/ca-certificates": networkCreateCases(networkCAs,
		func(t *testing.T) any { return caBody(t, "a3-ca") },
		func(t *testing.T) any {
			return map[string]any{"name": networkName("a3-ca"), "pem": gateCAPEM(t, false)}
		}),
	"PUT /api/v1/network/ca-certificates/{id}": networkItemCases("network_profile.updated", networkCAs, http.MethodPut,
		http.StatusOK, newCA, func(t *testing.T) any { return caBody(t, "a3-ca") }),
	"DELETE /api/v1/network/ca-certificates/{id}": networkItemCases("network_profile.deleted", networkCAs,
		http.MethodDelete, http.StatusNoContent, newCA, func(*testing.T) any { return nil }),
	"POST /api/v1/network/wifi-profiles": networkCreateCases(networkWiFi,
		func(t *testing.T) any { return eapBody("a3-wifi", gateCAID(t)) },
		func(*testing.T) any {
			return map[string]any{"name": networkName("a3-wifi"), "ssid": "Gate", "security": "wpa_psk"}
		}),
	"PUT /api/v1/network/wifi-profiles/{id}": networkItemCases("network_profile.updated", networkWiFi, http.MethodPut,
		http.StatusOK, newEAP, func(t *testing.T) any {
			return map[string]any{"name": networkName("a3-wifi"), "ssid": "Gate", "security": "wpa_psk",
				"psk_secret_id": gateSecretID(t)}
		}),
	"DELETE /api/v1/network/wifi-profiles/{id}": networkItemCases("network_profile.deleted", networkWiFi,
		http.MethodDelete, http.StatusNoContent, newEAP, func(*testing.T) any { return nil }),
	"POST /api/v1/network/wireguard-profiles": networkCreateCases(networkWireGuard,
		func(*testing.T) any { return wireGuardBody("a3-wg") },
		func(*testing.T) any {
			b := wireGuardBody("a3-wg")
			b["address_pool"] = "10.77.0.0/30"
			return b
		}),
	"PUT /api/v1/network/wireguard-profiles/{id}": networkItemCases("network_profile.updated", networkWireGuard,
		http.MethodPut, http.StatusOK, newWireGuard, func(*testing.T) any { return wireGuardBody("a3-wg") }),
	"DELETE /api/v1/network/wireguard-profiles/{id}": networkItemCases("network_profile.deleted", networkWireGuard,
		http.MethodDelete, http.StatusNoContent, newWireGuard, func(*testing.T) any { return nil }),
}

// TestNetworkProfiles is the gate of PDK-1187 (plan M22 decisions 25 to 29): the validation of decision 27 including
// the default-route rule, the immutable device group and pool of a WireGuard profile, the roles, the organization
// boundary, the in_use refusals of a named device group and configuration secret, and the network section a device
// receives: profiles with secret IDs, the passphrase sealed so that only the device's own key opens it, a WireGuard
// entry with key_epoch 1 and no address, nothing for a device outside the audience; a profile whose passphrase can no
// longer be sealed for the device is kept as published with secrets_carried (plan M22 decisions 87 to 89a).
func TestNetworkProfiles(t *testing.T) {
	u := adminUser(t, "net-admin")
	admin := adminStepper(u)
	group := namedGroup(t, admin.Portal, "network audience")
	other := namedGroup(t, admin.Portal, "network outside")

	admin.stepUp(t)
	res := call(t, admin.Portal, http.MethodPost, "/api/v1/config-secrets",
		map[string]any{"name": networkName("net-psk"), "value": base64.StdEncoding.EncodeToString([]byte("net-gate-passphrase"))})
	expectStatus(t, res, http.StatusCreated, "")
	secret := responseID(t, res).String()
	deleteSecretOnCleanup(t, admin, "/api/v1/config-secrets/"+secret)

	t.Run("validation", func(t *testing.T) {
		refused := map[string]struct {
			collection string
			body       map[string]any
		}{
			"wpa_psk without secret": {networkWiFi, map[string]any{"name": networkName("w"), "ssid": "Gate", "security": "wpa_psk"}},
			"wpa_eap with a password": {networkWiFi, map[string]any{"name": networkName("w"), "ssid": "Gate", "security": "wpa_eap",
				"eap": map[string]any{"method": "peap", "ca_certificate_id": gateCAID(t), "domain_suffix_match": "radius.example.org",
					"password": "stored"}}},
			"SSID of 33 bytes": {networkWiFi, map[string]any{"name": networkName("w"), "ssid": strings.Repeat("s", 33),
				"security": "wpa_psk", "psk_secret_id": secret}},
			"not a CA": {networkCAs, map[string]any{"name": networkName("ca"), "pem": gateCAPEM(t, false)}},
		}
		full := wireGuardBody("full")
		full["autoconnect"] = true
		full["peer"].(map[string]any)["allowed_ips"] = []string{"0.0.0.0/0"}
		refused["default route with autoconnect"] = struct {
			collection string
			body       map[string]any
		}{networkWireGuard, full}
		split := wireGuardBody("split")
		split["autoconnect"] = true
		split["peer"].(map[string]any)["allowed_ips"] = []string{"0.0.0.0/1", "128.0.0.0/1"}
		refused["split default route with autoconnect"] = struct {
			collection string
			body       map[string]any
		}{networkWireGuard, split}
		refused["SSID with a newline"] = struct {
			collection string
			body       map[string]any
		}{networkWiFi, map[string]any{"name": networkName("w"), "ssid": "Gate\n", "security": "wpa_psk", "psk_secret_id": secret}}
		for name, tc := range refused {
			admin.stepUp(t)
			res := call(t, admin.Portal, http.MethodPost, tc.collection, tc.body)
			if res.Status != http.StatusUnprocessableEntity || res.ProblemCode() != "invalid_request" {
				t.Errorf("%s: HTTP %d %s", name, res.Status, res.Body)
			}
		}
		full["autoconnect"] = false
		createNetwork(t, admin, networkWireGuard, full)
		admin.stepUp(t)
		expectStatus(t, call(t, admin.Portal, http.MethodPost, networkWireGuard, full), http.StatusConflict, "name_taken")
	})

	// Plan M22 decisions 95–97: Wi-Fi and WireGuard profiles share one name space, a group's Wi-Fi profile may take the
	// name of the organization's, and the tunnel's DNS servers and allowed IPs are IPv4 only.
	t.Run("names and IPv4", func(t *testing.T) {
		wifiFirst := map[string]any{"name": networkName("shared"), "ssid": "Gate", "security": "wpa_psk", "psk_secret_id": secret}
		createNetwork(t, admin, networkWiFi, wifiFirst)
		wgSame := wireGuardBody("unused")
		wgSame["name"] = wifiFirst["name"]
		admin.stepUp(t)
		expectStatus(t, call(t, admin.Portal, http.MethodPost, networkWireGuard, wgSame), http.StatusConflict, "name_taken")

		wgFirst := wireGuardBody("shared")
		wgFirst["address_pool"] = "10.79.0.0/24"
		createNetwork(t, admin, networkWireGuard, wgFirst)
		wifiSame := map[string]any{"name": wgFirst["name"], "ssid": "Gate", "security": "wpa_psk", "psk_secret_id": secret}
		admin.stepUp(t)
		expectStatus(t, call(t, admin.Portal, http.MethodPost, networkWiFi, wifiSame), http.StatusConflict, "name_taken")

		orgWide := map[string]any{"name": networkName("layered"), "ssid": "Gate", "security": "wpa_psk", "psk_secret_id": secret}
		createNetwork(t, admin, networkWiFi, orgWide)
		grouped := maps.Clone(orgWide)
		grouped["device_group_id"] = group
		createNetwork(t, admin, networkWiFi, grouped)

		v6DNS := wireGuardBody("v6dns")
		v6DNS["dns"] = []string{"fd00::53"}
		v6Route := wireGuardBody("v6route")
		v6Route["peer"].(map[string]any)["allowed_ips"] = []string{"10.0.0.0/8", "fd00::/64"}
		for field, body := range map[string]map[string]any{"dns: ": v6DNS, "allowed_ips: ": v6Route} {
			admin.stepUp(t)
			res := call(t, admin.Portal, http.MethodPost, networkWireGuard, body)
			if res.Status != http.StatusUnprocessableEntity || res.ProblemCode() != "invalid_request" {
				t.Errorf("%s: HTTP %d %s", field, res.Status, res.Body)
				continue
			}
			if d := problemDetail(t, res); !strings.Contains(d, field) || !strings.Contains(d, "IPv4") {
				t.Errorf("refused for another reason than the IPv6 %s: %s", strings.TrimSuffix(field, ": "), d)
			}
		}
	})

	scoped := wireGuardBody("scoped")
	scoped["device_group_id"] = group
	wg := createNetwork(t, admin, networkWireGuard, scoped)
	wifiBody := map[string]any{"name": networkName("office"), "ssid": "Office", "security": "wpa_psk", "psk_secret_id": secret,
		"device_group_id": group}
	wifi := createNetwork(t, admin, networkWiFi, wifiBody)

	t.Run("immutable device group and pool", func(t *testing.T) {
		for field, value := range map[string]any{"device_group_id": other, "address_pool": "10.78.0.0/24"} {
			body := wireGuardBody("scoped")
			body["name"], body["device_group_id"] = scoped["name"], group
			body[field] = value
			admin.stepUp(t)
			expectStatus(t, call(t, admin.Portal, http.MethodPut, wg, body), http.StatusUnprocessableEntity, "invalid_request")
		}
	})

	t.Run("roles and organizations", func(t *testing.T) {
		expectStatus(t, call(t, withoutStepUp(t, u), http.MethodPost, networkWireGuard, wireGuardBody("x")), http.StatusForbidden, "step_up_required")
		op := operatorUser(t)
		expectStatus(t, call(t, op.Portal, http.MethodPost, networkWireGuard, wireGuardBody("x")), http.StatusForbidden, "forbidden")
		expectStatus(t, call(t, op.Portal, http.MethodGet, wg, nil), http.StatusOK, "")
		carol := login(t, env.Carol)
		for _, path := range []string{wg, wifi} {
			expectStatus(t, call(t, carol, http.MethodGet, path, nil), http.StatusNotFound, "not_found")
		}
	})

	t.Run("in use", func(t *testing.T) {
		admin.stepUp(t)
		expectStatus(t, call(t, admin.Portal, http.MethodDelete, "/api/v1/device-groups/"+group, nil), http.StatusConflict, "in_use")
		admin.stepUp(t)
		expectStatus(t, call(t, admin.Portal, http.MethodDelete, "/api/v1/config-secrets/"+secret, nil), http.StatusConflict, "in_use")
		got := call(t, admin.Portal, http.MethodGet, wifi, nil)
		expectStatus(t, got, http.StatusOK, "")
		if !strings.Contains(string(got.Body), group) || !strings.Contains(string(got.Body), secret) {
			t.Fatalf("the profile changed: %s", got.Body)
		}
	})

	t.Run("bundle", func(t *testing.T) {
		private, public, err := secretbox.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		otherKey, _, err := secretbox.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		member := activeDevice(t, admin.Portal, group, "net-member-"+uniqueSuffix())
		outside := activeDevice(t, admin.Portal, other, "net-outside-"+uniqueSuffix())
		member.AgentVersion, member.SchemaVersions = networkAgent, []int{1, 2}
		member.SecretsPublicKey = base64.StdEncoding.EncodeToString(public)
		outside.AgentVersion, outside.SchemaVersions = networkAgent, []int{1, 2}
		// The new agent version and key reach the server with a check-in; the profile's update then recompiles the group.
		for _, d := range []*devicesim.Device{member, outside} {
			if _, res, err := d.Checkin(testContext(t, time.Minute)); err != nil || res.Status != http.StatusOK {
				t.Fatalf("check-in: %v %d", err, res.Status)
			}
		}
		admin.stepUp(t)
		expectStatus(t, call(t, admin.Portal, http.MethodPut, wg, scoped), http.StatusOK, "")
		b := latestBundle(t, member, 2*time.Minute, func(b *bundle.Bundle) bool { return b.Network != nil && len(b.Network.WiFi) == 1 })
		if len(b.Network.WireGuard) != 1 || b.Network.WireGuard[0].KeyEpoch != 1 || b.Network.WireGuard[0].Address != "" {
			t.Fatalf("wireguard %+v", b.Network.WireGuard)
		}
		if b.Network.WiFi[0].PSKSecretID != secret || len(b.Secrets) != 1 || b.Secrets[0].ID != secret {
			t.Fatalf("wifi %+v, secrets %+v", b.Network.WiFi, b.Secrets)
		}
		if v, err := bundle.OpenSecret(b, private, secret); err != nil || string(v) != "net-gate-passphrase" {
			t.Fatalf("open with the device's key = %q, %v", v, err)
		}
		if _, err := bundle.OpenSecret(b, otherKey, secret); !errors.Is(err, secretbox.ErrOpen) {
			t.Fatalf("open with another key: %v", err)
		}
		if raw, _ := bundle.Encode(*b); strings.Contains(string(raw), "net-gate-passphrase") {
			t.Fatal("the bundle carries the passphrase")
		}
		ob := latestBundle(t, outside, 2*time.Minute, func(*bundle.Bundle) bool { return true })
		if ob.Network != nil {
			for _, g := range ob.Network.WireGuard {
				if strings.HasSuffix(wg, g.ID) {
					t.Fatal("a device outside the audience got the WireGuard profile")
				}
			}
			if len(ob.Network.WiFi) != 0 {
				t.Fatal("a device outside the audience got the Wi-Fi profile")
			}
		}

		// Plan M22 decisions 87 to 89a: the member reports a key the passphrase cannot be sealed to, and the profile's
		// SSID changes. The member keeps the Wi-Fi profile as published (SSID Office) with secrets_carried, and the
		// secret cannot be deleted while its published configuration names it; its own key ends the carry.
		member.SecretsPublicKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
		if _, res, err := member.Checkin(testContext(t, time.Minute)); err != nil || res.Status != http.StatusOK {
			t.Fatalf("check-in with the unusable key: %v %d", err, res.Status)
		}
		moved := maps.Clone(wifiBody)
		moved["ssid"] = "Moved"
		admin.stepUp(t)
		expectStatus(t, call(t, admin.Portal, http.MethodPut, wifi, moved), http.StatusOK, "")
		// A concurrent change elsewhere in the configuration: without one, the carried bundle equals the published one
		// and nothing is republished (plan M22 decision 92).
		withDNS := maps.Clone(scoped)
		withDNS["dns"] = []string{"10.77.0.53"}
		admin.stepUp(t)
		expectStatus(t, call(t, admin.Portal, http.MethodPut, wg, withDNS), http.StatusOK, "")
		wifiID := wifi[strings.LastIndex(wifi, "/")+1:]
		query := url.Values{"device_id": {member.DeviceID}, "code": {"secrets_carried"}, "page_size": {"100"}}.Encode()
		var carried []struct {
			Params map[string]any `json:"params"`
		}
		for deadline := time.Now().Add(2 * time.Minute); len(carried) == 0 && time.Now().Before(deadline); time.Sleep(time.Second) {
			res := call(t, admin.Portal, http.MethodGet, "/api/v1/compile-warnings?"+query, nil)
			expectStatus(t, res, http.StatusOK, "")
			var page struct {
				Items []struct {
					Params map[string]any `json:"params"`
				} `json:"items"`
			}
			if err := res.JSON(&page); err != nil {
				t.Fatal(err)
			}
			carried = page.Items
		}
		if len(carried) != 1 || carried[0].Params["resource_id"] != "network:wifi:"+wifiID || carried[0].Params["reason"] != "key_changed" {
			t.Fatalf("secrets_carried warnings %+v", carried)
		}
		// The rest of the configuration is current (the WireGuard DNS), the Wi-Fi profile is the published one.
		if b := latestBundle(t, member, 2*time.Minute, func(b *bundle.Bundle) bool {
			return b.Network != nil && len(b.Network.WireGuard) == 1 && slices.Equal(b.Network.WireGuard[0].DNS, []string{"10.77.0.53"})
		}); len(b.Network.WiFi) != 1 || b.Network.WiFi[0].SSID != "Office" {
			t.Fatalf("the carried profile: %+v", b.Network)
		}
		admin.stepUp(t)
		res := call(t, admin.Portal, http.MethodDelete, "/api/v1/config-secrets/"+secret, nil)
		expectStatus(t, res, http.StatusConflict, "in_use")
		if d := problemDetail(t, res); !strings.Contains(d, "/api/v1/devices?config_secret_id="+secret) {
			t.Fatalf("the refusal does not name the device list: %s", d)
		}

		member.SecretsPublicKey = base64.StdEncoding.EncodeToString(public)
		if _, res, err := member.Checkin(testContext(t, time.Minute)); err != nil || res.Status != http.StatusOK {
			t.Fatalf("check-in with the device's key: %v %d", err, res.Status)
		}
		b = latestBundle(t, member, 2*time.Minute, func(b *bundle.Bundle) bool {
			return b.Network != nil && len(b.Network.WiFi) == 1 && b.Network.WiFi[0].SSID == "Moved"
		})
		if v, err := bundle.OpenSecret(b, private, secret); err != nil || string(v) != "net-gate-passphrase" {
			t.Fatalf("after the carry: %q, %v", v, err)
		}
	})
}
