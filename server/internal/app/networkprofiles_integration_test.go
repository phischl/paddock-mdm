package app_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/domain/audit"
	"github.com/phischl/paddock-mdm/server/internal/principal"
	"github.com/phischl/paddock-mdm/server/internal/problem"
)

// wgGatewayPublic is the gateway's public WireGuard value of the tests: 32 bytes, standard base64.
const wgGatewayPublic = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="

type networkWorld struct {
	harness
	n       *app.NetworkProfiles
	secrets *app.ConfigSecrets
	groups  *app.DeviceGroups
	admin   context.Context
}

func newNetworkWorld(t *testing.T) networkWorld {
	t.Helper()
	h := newHarness(t)
	return networkWorld{harness: h, n: app.NewNetworkProfiles(h.runner, h.orgPool),
		secrets: app.NewConfigSecrets(h.runner, h.orgPool, &fakeKeys{}), groups: app.NewDeviceGroups(h.runner, h.orgPool),
		admin: stepped(h.org, principal.RoleOrgAdmin)}
}

func caPEM(t *testing.T, isCA bool) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "corp"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), BasicConstraintsValid: true, IsCA: isCA}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func wireGuardInput(name string) app.WireGuardInput {
	return app.WireGuardInput{Name: name, AddressPool: "10.20.0.0/22", PeerPublicKey: wgGatewayPublic,
		PeerEndpoint: "vpn.example.org:51820", PeerAllowedIPs: []string{"10.0.0.0/8"}}
}

// expectProblem fails unless err is a problem with the code and status.
func expectNetworkProblem(t *testing.T, what string, err error, code string, status int) {
	t.Helper()
	var p *problem.Error
	if !errors.As(err, &p) || p.Code != code || p.Status != status {
		t.Fatalf("%s: %v, want %s (%d)", what, err, code, status)
	}
}

func (w networkWorld) stateChanges(t *testing.T) int {
	t.Helper()
	var n int
	if err := w.super.QueryRow(context.Background(), `SELECT count(*) FROM outbox WHERE payload ->> 'scope' IN ('org', 'device_group')
		AND organization_id = $1`, w.org).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestNetworkProfileValidation is plan M22 decision 27 through the use cases: every refusal is 422 invalid_request.
func TestNetworkProfileValidation(t *testing.T) {
	w := newNetworkWorld(t)
	if _, err := w.n.CreateCACertificate(w.admin, app.CAInput{Name: "leaf", PEM: caPEM(t, false)}); err != nil {
		expectNetworkProblem(t, "leaf certificate", err, "invalid_request", http.StatusUnprocessableEntity)
	} else {
		t.Fatal("a certificate that is not a CA was stored")
	}
	ca, err := w.n.CreateCACertificate(w.admin, app.CAInput{Name: "corp-ca", PEM: caPEM(t, true)})
	if err != nil || len(ca.FingerprintSha256) != 64 {
		t.Fatalf("ca %+v, %v", ca, err)
	}

	_, err = w.n.CreateWiFiProfile(w.admin, app.WiFiInput{Name: "office", SSID: "Office", Security: "wpa_psk"})
	expectNetworkProblem(t, "wpa_psk without secret", err, "invalid_request", http.StatusUnprocessableEntity)
	secret, err := w.secrets.Create(w.admin, "office-psk", []byte("passphrase-1"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = w.n.CreateWiFiProfile(w.admin, app.WiFiInput{Name: "office", SSID: strings.Repeat("s", 33), Security: "wpa_psk", PSKSecretID: &secret.ID})
	expectNetworkProblem(t, "SSID of 33 bytes", err, "invalid_request", http.StatusUnprocessableEntity)
	missing := uuid.New()
	_, err = w.n.CreateWiFiProfile(w.admin, app.WiFiInput{Name: "office", SSID: "Office", Security: "wpa_psk", PSKSecretID: &missing})
	expectNetworkProblem(t, "unknown secret", err, "invalid_request", http.StatusUnprocessableEntity)
	_, err = w.n.CreateWiFiProfile(w.admin, app.WiFiInput{Name: "corp", SSID: "Corp", Security: "wpa_eap",
		EAP: &bundle.NetworkEAP{Method: "peap", CACertificateID: missing.String(), DomainSuffixMatch: "radius.example.org"}})
	expectNetworkProblem(t, "unknown EAP CA", err, "invalid_request", http.StatusUnprocessableEntity)
	if _, err := w.n.CreateWiFiProfile(w.admin, app.WiFiInput{Name: "office", SSID: strings.Repeat("s", 32), Security: "wpa_psk",
		PSKSecretID: &secret.ID, Autoconnect: true}); err != nil {
		t.Fatalf("SSID of 32 bytes: %v", err)
	}

	in := wireGuardInput("vpn-full")
	in.PeerAllowedIPs, in.Autoconnect = []string{"0.0.0.0/0"}, true
	_, err = w.n.CreateWireGuardProfile(w.admin, in)
	expectNetworkProblem(t, "default route with autoconnect", err, "invalid_request", http.StatusUnprocessableEntity)
	in.Autoconnect = false
	if _, err := w.n.CreateWireGuardProfile(w.admin, in); err != nil {
		t.Fatalf("default route without autoconnect: %v", err)
	}
	_, err = w.n.CreateWireGuardProfile(w.admin, in)
	expectNetworkProblem(t, "second WireGuard profile of the same name", err, "name_taken", http.StatusConflict)
	in = wireGuardInput("vpn-pool")
	in.AddressPool = "10.20.0.0/29"
	_, err = w.n.CreateWireGuardProfile(w.admin, in)
	expectNetworkProblem(t, "pool /29", err, "invalid_request", http.StatusUnprocessableEntity)
}

// TestNetworkProfileWrites: audit params kind and name, a state change per write, the immutable device group and
// address pool of a WireGuard profile, the roles and the organization boundary.
func TestNetworkProfileWrites(t *testing.T) {
	w := newNetworkWorld(t)
	group, other := w.group(t, w.org), w.group(t, w.org)
	before := w.stateChanges(t)
	in := wireGuardInput("vpn")
	in.DeviceGroupID = &group
	wg, err := w.n.CreateWireGuardProfile(w.admin, in)
	if err != nil {
		t.Fatal(err)
	}
	if evs := w.events(t, w.org, audit.CodeNetworkProfileCreated); len(evs) != 1 || evs[0].Params["kind"] != "wireguard" || evs[0].Params["name"] != "vpn" {
		t.Fatalf("created events %+v", evs)
	}
	changed := in
	changed.DeviceGroupID = &other
	_, err = w.n.UpdateWireGuardProfile(w.admin, wg.ID, changed)
	expectNetworkProblem(t, "another device group", err, "invalid_request", http.StatusUnprocessableEntity)
	changed = in
	changed.DeviceGroupID = nil
	_, err = w.n.UpdateWireGuardProfile(w.admin, wg.ID, changed)
	expectNetworkProblem(t, "organization-wide", err, "invalid_request", http.StatusUnprocessableEntity)
	changed = in
	changed.AddressPool = "10.30.0.0/22"
	_, err = w.n.UpdateWireGuardProfile(w.admin, wg.ID, changed)
	expectNetworkProblem(t, "another address pool", err, "invalid_request", http.StatusUnprocessableEntity)
	changed = in
	changed.PeerEndpoint, changed.DNS = "vpn2.example.org:51820", []string{"10.20.0.1"}
	updated, err := w.n.UpdateWireGuardProfile(w.admin, wg.ID, changed)
	if err != nil || updated.PeerEndpoint != "vpn2.example.org:51820" || updated.AddressPool != wg.AddressPool {
		t.Fatalf("update %+v, %v", updated, err)
	}
	if got := w.stateChanges(t) - before; got != 2 {
		t.Fatalf("%d state changes after a create and an update, want 2", got)
	}

	for name, ctx := range map[string]context.Context{
		"no step-up": w.harness.admin(principal.RoleOrgAdmin),
		"operator":   stepped(w.org, principal.RoleOrgOperator),
		"auditor":    stepped(w.org, principal.RoleOrgAuditor),
	} {
		if _, err := w.n.CreateWireGuardProfile(ctx, wireGuardInput("other")); err == nil {
			t.Errorf("%s created a profile", name)
		}
		if err := w.n.DeleteWireGuardProfile(ctx, wg.ID); err == nil {
			t.Errorf("%s deleted a profile", name)
		}
		if _, err := w.n.GetWireGuardProfile(ctx, wg.ID); err != nil && name != "no step-up" {
			t.Errorf("%s cannot read: %v", name, err)
		}
	}
	if _, err := w.n.CreateWireGuardProfile(w.harness.admin(principal.RoleOrgAdmin), wireGuardInput("other")); !errors.Is(err, problem.StepUpRequired) {
		t.Errorf("without step-up: %v", err)
	}
	if _, err := w.n.CreateWireGuardProfile(stepped(w.org, principal.RoleOrgOperator), wireGuardInput("other")); !errors.Is(err, problem.Forbidden) {
		t.Errorf("operator: %v", err)
	}

	foreign := stepped(w.otherOrg(t), principal.RoleOrgAdmin)
	if _, err := w.n.GetWireGuardProfile(foreign, wg.ID); !errors.Is(err, problem.NotFound) {
		t.Errorf("get across organizations: %v", err)
	}
	if _, err := w.n.UpdateWireGuardProfile(foreign, wg.ID, in); !errors.Is(err, problem.NotFound) {
		t.Errorf("update across organizations: %v", err)
	}
	if err := w.n.DeleteWireGuardProfile(foreign, wg.ID); !errors.Is(err, problem.NotFound) {
		t.Errorf("delete across organizations: %v", err)
	}
	if l, err := w.n.ListWireGuardProfiles(foreign, app.ManagedQuery{Page: app.ListPage{Sort: "name", Limit: 25}}); err != nil || l.Count != 0 {
		t.Errorf("list of the other organization: %+v %v", l, err)
	}
	_, err = w.n.CreateWireGuardProfile(foreign, in)
	expectNetworkProblem(t, "another organization's device group", err, "invalid_request", http.StatusUnprocessableEntity)

	if err := w.n.DeleteWireGuardProfile(w.admin, wg.ID); err != nil {
		t.Fatal(err)
	}
	evs := w.events(t, w.org, audit.CodeNetworkProfileDeleted)
	var succeeded []audit.Event
	for _, e := range evs {
		if e.Outcome == "success" {
			succeeded = append(succeeded, e)
		}
	}
	if len(evs) != 4 || len(succeeded) != 1 || succeeded[0].Params["peers"] != float64(0) || succeeded[0].Params["name"] != "vpn" {
		t.Fatalf("deleted events %+v", evs)
	}
}

// TestNetworkProfileReferences is decision 25 and the in_use paths: a device group and a configuration secret that a
// profile names cannot be deleted, a CA an EAP profile names neither, and the profile stays unchanged; another
// organization's secret cannot be named.
func TestNetworkProfileReferences(t *testing.T) {
	w := newNetworkWorld(t)
	group := w.group(t, w.org)
	secret, err := w.secrets.Create(w.admin, "office-psk", []byte("passphrase-1"))
	if err != nil {
		t.Fatal(err)
	}
	wifi, err := w.n.CreateWiFiProfile(w.admin, app.WiFiInput{Name: "office", DeviceGroupID: &group, SSID: "Office",
		Security: "wpa_psk", PSKSecretID: &secret.ID, Autoconnect: true})
	if err != nil {
		t.Fatal(err)
	}

	err = w.groups.Delete(w.admin, group)
	expectNetworkProblem(t, "delete a named group", err, "in_use", http.StatusConflict)
	err = w.secrets.Delete(w.admin, secret.ID)
	expectNetworkProblem(t, "delete a named secret", err, "in_use", http.StatusConflict)
	if got, err := w.n.GetWiFiProfile(w.admin, wifi.ID); err != nil || got.UpdatedAt != wifi.UpdatedAt ||
		got.DeviceGroupID != wifi.DeviceGroupID || got.PskSecretID != wifi.PskSecretID {
		t.Fatalf("profile after the refused deletions %+v, %v", got, err)
	}

	ca, err := w.n.CreateCACertificate(w.admin, app.CAInput{Name: "corp-ca", PEM: caPEM(t, true)})
	if err != nil {
		t.Fatal(err)
	}
	eap, err := w.n.CreateWiFiProfile(w.admin, app.WiFiInput{Name: "corp", SSID: "Corp", Security: "wpa_eap",
		EAP: &bundle.NetworkEAP{Method: "ttls", CACertificateID: ca.ID.String(), DomainSuffixMatch: "radius.example.org"}})
	if err != nil {
		t.Fatal(err)
	}
	err = w.n.DeleteCACertificate(w.admin, ca.ID)
	expectNetworkProblem(t, "delete a named CA", err, "in_use", http.StatusConflict)
	if err := w.n.DeleteWiFiProfile(w.admin, eap.ID); err != nil {
		t.Fatal(err)
	}
	if err := w.n.DeleteCACertificate(w.admin, ca.ID); err != nil {
		t.Fatalf("delete an unnamed CA: %v", err)
	}

	other := w.otherOrg(t)
	foreignAdmin := stepped(other, principal.RoleOrgAdmin)
	foreignSecret, err := w.secrets.Create(foreignAdmin, "foreign-psk", []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = w.n.CreateWiFiProfile(w.admin, app.WiFiInput{Name: "guest", SSID: "Guest", Security: "wpa_psk", PSKSecretID: &foreignSecret.ID})
	expectNetworkProblem(t, "another organization's secret", err, "invalid_request", http.StatusUnprocessableEntity)

	if err := w.n.DeleteWiFiProfile(w.admin, wifi.ID); err != nil {
		t.Fatal(err)
	}
	if err := w.secrets.Delete(w.admin, secret.ID); err != nil {
		t.Fatalf("delete an unnamed secret: %v", err)
	}
	if err := w.groups.Delete(w.admin, group); err != nil {
		t.Fatalf("delete an unnamed group: %v", err)
	}
}

// carryCA records that a device of org, named hostname, published a Wi-Fi copy that names the CA certificate ca (plan
// M22 decision 89), and returns the device.
func (w networkWorld) carryCA(t *testing.T, org uuid.UUID, hostname string, ca uuid.UUID) uuid.UUID {
	t.Helper()
	ctx := context.Background()
	dev := uuid.Must(uuid.NewV7())
	if _, err := w.super.Exec(ctx, "INSERT INTO device (id, organization_id, hostname, state) VALUES ($1, $2, $3, 'active')",
		dev, org, hostname); err != nil {
		t.Fatal(err)
	}
	spec := fmt.Sprintf(`{"id":%q,"name":"corp","ca":{"id":%q,"name":"corp-ca","pem":"x"}}`, uuid.NewString(), ca.String())
	if _, err := w.super.Exec(ctx, `INSERT INTO device_published_secret_use (organization_id, device_id, resource_id, spec, secret_ids)
		VALUES ($1, $2, $3, $4::jsonb, '{}')`, org, dev, "network:wifi:"+uuid.NewString(), spec); err != nil {
		t.Fatal(err)
	}
	return dev
}

// TestNetworkCADeletePublished is plan M22 decision 89 with the main addendum of 2026-12-15: a CA certificate that a
// device's published Wi-Fi copy still carries is not deleted, also once no Wi-Fi profile names it. The 409 in_use counts
// the devices, names the first, gives the device list filter and the way out; the delete succeeds once the devices were
// compiled without it. Another organization's copy naming the ID never blocks, and another organization's CA is
// not_found.
func TestNetworkCADeletePublished(t *testing.T) {
	w := newNetworkWorld(t)
	ca, err := w.n.CreateCACertificate(w.admin, app.CAInput{Name: "corp-ca", PEM: caPEM(t, true)})
	if err != nil {
		t.Fatal(err)
	}
	var devs []uuid.UUID
	for _, h := range []string{"ca-f", "ca-e", "ca-d", "ca-c", "ca-b", "ca-a"} {
		devs = append(devs, w.carryCA(t, w.org, h, ca.ID))
	}
	err = w.n.DeleteCACertificate(w.admin, ca.ID)
	expectNetworkProblem(t, "delete a carried CA", err, "in_use", http.StatusConflict)
	var p *problem.Error
	if errors.As(err, &p) {
		for _, want := range []string{"6 devices", "ca-a, ca-b, ca-c, ca-d, ca-e and 1 more",
			"/api/v1/devices?ca_certificate_id=" + ca.ID.String(), "secrets_carried", "encryption key", "audience"} {
			if !strings.Contains(p.Detail, want) {
				t.Errorf("the detail does not say %q: %s", want, p.Detail)
			}
		}
	}
	listed, err := app.NewDevices(w.runner, w.orgPool, nil).List(stepped(w.org, principal.RoleOrgAuditor),
		app.DeviceQuery{Page: app.ListPage{Sort: "hostname", Limit: 25}, CACertificateID: &ca.ID})
	if err != nil || listed.Count != 6 || listed.Items[0].Device.Hostname != "ca-a" {
		t.Fatalf("the device list filter: %d devices, %v", listed.Count, err)
	}
	if got, err := w.n.GetCACertificate(w.admin, ca.ID); err != nil || got.ID != ca.ID {
		t.Fatalf("the CA after the refused delete: %+v, %v", got, err)
	}

	if _, err := w.super.Exec(context.Background(), "DELETE FROM device_published_secret_use WHERE device_id = ANY($1)", devs); err != nil {
		t.Fatal(err)
	}
	if err := w.n.DeleteCACertificate(w.admin, ca.ID); err != nil {
		t.Fatalf("delete after the recompile: %v", err)
	}

	other := w.otherOrg(t)
	mine, err := w.n.CreateCACertificate(w.admin, app.CAInput{Name: "guest-ca", PEM: caPEM(t, true)})
	if err != nil {
		t.Fatal(err)
	}
	w.carryCA(t, other, "foreign-host", mine.ID)
	listed, err = app.NewDevices(w.runner, w.orgPool, nil).List(stepped(w.org, principal.RoleOrgAuditor),
		app.DeviceQuery{Page: app.ListPage{Sort: "hostname", Limit: 25}, CACertificateID: &mine.ID})
	if err != nil || listed.Count != 0 {
		t.Fatalf("the filter crossed organizations: %d devices, %v", listed.Count, err)
	}
	if err := w.n.DeleteCACertificate(w.admin, mine.ID); err != nil {
		t.Fatalf("another organization's copy blocked the delete: %v", err)
	}
	foreign := stepped(other, principal.RoleOrgAdmin)
	theirs, err := w.n.CreateCACertificate(foreign, app.CAInput{Name: "their-ca", PEM: caPEM(t, true)})
	if err != nil {
		t.Fatal(err)
	}
	w.carryCA(t, other, "their-host", theirs.ID)
	err = w.n.DeleteCACertificate(w.admin, theirs.ID)
	expectNetworkProblem(t, "delete another organization's CA", err, "not_found", http.StatusNotFound)
	err = w.n.DeleteCACertificate(foreign, theirs.ID)
	expectNetworkProblem(t, "the other organization's own delete", err, "in_use", http.StatusConflict)
}

const (
	wifiTakenDetail = "a Wi-Fi profile with this name exists; Wi-Fi and WireGuard profiles share their names"
	wgTakenDetail   = "a WireGuard profile with this name exists; Wi-Fi and WireGuard profiles share their names"
)

func (w networkWorld) wifiInput(t *testing.T, name string, group *uuid.UUID) app.WiFiInput {
	t.Helper()
	secret, err := w.secrets.Create(w.admin, "psk-"+uuid.NewString()[:8], []byte("passphrase-1"))
	if err != nil {
		t.Fatal(err)
	}
	return app.WiFiInput{Name: name, DeviceGroupID: group, SSID: "Office", Security: "wpa_psk", PSKSecretID: &secret.ID}
}

func expectDetail(t *testing.T, what string, err error, code, detail string) {
	t.Helper()
	expectNetworkProblem(t, what, err, code, http.StatusConflict)
	var p *problem.Error
	if errors.As(err, &p) && p.Detail != detail {
		t.Fatalf("%s: detail %q, want %q", what, p.Detail, detail)
	}
}

// failedEvents counts the refused attempts of a code with the error code.
func (w networkWorld) failedEvents(t *testing.T, org uuid.UUID, code audit.Code, errCode string) int {
	t.Helper()
	n := 0
	for _, e := range w.events(t, org, code) {
		if e.Outcome == "failure" && e.ErrorCode == errCode {
			n++
		}
	}
	return n
}

// TestNetworkProfileOneNameSpace is plan M22 decision 95: a name belongs to a Wi-Fi or a WireGuard profile of an
// organization, never both; within Wi-Fi the scopes stay independent (decision 88) and CA certificates are separate.
func TestNetworkProfileOneNameSpace(t *testing.T) {
	w := newNetworkWorld(t)
	group := w.group(t, w.org)

	wg, err := w.n.CreateWireGuardProfile(w.admin, wireGuardInput("office"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = w.n.CreateWiFiProfile(w.admin, w.wifiInput(t, "office", nil))
	expectDetail(t, "Wi-Fi named like a WireGuard profile", err, "name_taken", wgTakenDetail)
	_, err = w.n.CreateWiFiProfile(w.admin, w.wifiInput(t, "office", &group))
	expectDetail(t, "device-group Wi-Fi named like a WireGuard profile", err, "name_taken", wgTakenDetail)
	if got := w.failedEvents(t, w.org, audit.CodeNetworkProfileCreated, "name_taken"); got != 2 {
		t.Fatalf("%d refused create events, want 2", got)
	}
	var rows int
	if err := w.super.QueryRow(context.Background(), `SELECT count(*) FROM network_wifi_profile WHERE organization_id = $1`, w.org).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("%d Wi-Fi rows stored, %v", rows, err)
	}

	// Rename a Wi-Fi profile to the WireGuard profile's name; the own name stays writable.
	home, err := w.n.CreateWiFiProfile(w.admin, w.wifiInput(t, "home", nil))
	if err != nil {
		t.Fatal(err)
	}
	renamed := w.wifiInput(t, "office", nil)
	_, err = w.n.UpdateWiFiProfile(w.admin, home.ID, renamed)
	expectDetail(t, "rename to a WireGuard name", err, "name_taken", wgTakenDetail)
	if got, err := w.n.GetWiFiProfile(w.admin, home.ID); err != nil || got.Name != "home" {
		t.Fatalf("stored name %q, %v", got.Name, err)
	}
	if got := w.failedEvents(t, w.org, audit.CodeNetworkProfileUpdated, "name_taken"); got != 1 {
		t.Fatalf("%d refused update events, want 1", got)
	}
	keep := w.wifiInput(t, "home", nil)
	if _, err := w.n.UpdateWiFiProfile(w.admin, home.ID, keep); err != nil {
		t.Fatalf("update keeping the name: %v", err)
	}

	// The reverse: a WireGuard profile created or renamed to a Wi-Fi name.
	_, err = w.n.CreateWireGuardProfile(w.admin, wireGuardInput("home"))
	expectDetail(t, "WireGuard named like a Wi-Fi profile", err, "name_taken", wifiTakenDetail)
	in := wireGuardInput("office")
	in.PeerEndpoint = "vpn2.example.org:51820"
	if _, err := w.n.UpdateWireGuardProfile(w.admin, wg.ID, in); err != nil {
		t.Fatalf("WireGuard update keeping the name: %v", err)
	}
	in.Name = "home"
	_, err = w.n.UpdateWireGuardProfile(w.admin, wg.ID, in)
	expectDetail(t, "WireGuard rename to a Wi-Fi name", err, "name_taken", wifiTakenDetail)
	if got, err := w.n.GetWireGuardProfile(w.admin, wg.ID); err != nil || got.Name != "office" {
		t.Fatalf("stored name %q, %v", got.Name, err)
	}

	if got := w.failedEvents(t, w.org, audit.CodeNetworkProfileCreated, "name_taken"); got != 3 {
		t.Fatalf("%d refused create events, want 3", got)
	}
	if got := w.failedEvents(t, w.org, audit.CodeNetworkProfileUpdated, "name_taken"); got != 2 {
		t.Fatalf("%d refused update events, want 2", got)
	}
	if err := w.super.QueryRow(context.Background(), `SELECT count(*) FROM network_wireguard_profile WHERE organization_id = $1 AND name = 'home'`, w.org).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("%d WireGuard rows named home, %v", rows, err)
	}

	// A device-group Wi-Fi profile alone blocks the name for WireGuard as well.
	if _, err := w.n.CreateWiFiProfile(w.admin, w.wifiInput(t, "lab", &group)); err != nil {
		t.Fatal(err)
	}
	_, err = w.n.CreateWireGuardProfile(w.admin, wireGuardInput("lab"))
	expectDetail(t, "WireGuard named like a device-group Wi-Fi profile", err, "name_taken", wifiTakenDetail)

	// Decision 88: organization-wide and device-group Wi-Fi of one name; the same scope still clashes.
	if _, err := w.n.CreateWiFiProfile(w.admin, w.wifiInput(t, "guest", nil)); err != nil {
		t.Fatal(err)
	}
	if _, err := w.n.CreateWiFiProfile(w.admin, w.wifiInput(t, "guest", &group)); err != nil {
		t.Fatalf("device-group Wi-Fi next to the organization-wide one: %v", err)
	}
	_, err = w.n.CreateWiFiProfile(w.admin, w.wifiInput(t, "guest", nil))
	expectDetail(t, "second Wi-Fi in one scope", err, "name_taken", "a network profile of this kind with this name exists in the same scope")

	// CA certificates have their own name space.
	for _, name := range []string{"home", "office"} {
		if _, err := w.n.CreateCACertificate(w.admin, app.CAInput{Name: name, PEM: caPEM(t, true)}); err != nil {
			t.Fatalf("CA certificate %q: %v", name, err)
		}
	}

	// Another organization is not affected, and the other direction works there too.
	foreign := w.otherOrg(t)
	other := stepped(foreign, principal.RoleOrgAdmin)
	if _, err := w.n.CreateWireGuardProfile(other, wireGuardInput("home")); err != nil {
		t.Fatalf("WireGuard named like another organization's Wi-Fi profile: %v", err)
	}
	if got := w.failedEvents(t, foreign, audit.CodeNetworkProfileCreated, "name_taken"); got != 0 {
		t.Fatalf("%d refused events in the other organization", got)
	}
}

// TestNetworkProfileNameRace: a Wi-Fi and a WireGuard profile created concurrently under one name give exactly one
// success, whatever the interleaving (the advisory lock of decision 95).
func TestNetworkProfileNameRace(t *testing.T) {
	w := newNetworkWorld(t)
	for i := range 20 {
		name := fmt.Sprintf("race-%d", i)
		wifi := w.wifiInput(t, name, nil)
		errs := make(chan error, 2)
		start := make(chan struct{})
		go func() {
			<-start
			_, err := w.n.CreateWiFiProfile(w.admin, wifi)
			errs <- err
		}()
		go func() {
			<-start
			_, err := w.n.CreateWireGuardProfile(w.admin, wireGuardInput(name))
			errs <- err
		}()
		close(start)
		ok, taken := 0, 0
		for range 2 {
			err := <-errs
			var p *problem.Error
			switch {
			case err == nil:
				ok++
			case errors.As(err, &p) && p.Code == "name_taken":
				taken++
			default:
				t.Fatalf("round %d: %v", i, err)
			}
		}
		if ok != 1 || taken != 1 {
			t.Fatalf("round %d: %d created, %d name_taken, want 1 and 1", i, ok, taken)
		}
	}
}

// TestNetworkProfileInterfaceCollision is plan M22 decision 94: the IDs below give one interface name; the second
// create is refused with 409 conflict, stores nothing and the repeated request succeeds. The check is per organization.
func TestNetworkProfileInterfaceCollision(t *testing.T) {
	first := uuid.MustParse("0193c1a2-7b3c-7d4e-8f90-000000012156")
	second := uuid.MustParse("0193c1a2-7b3c-7d4e-8f90-0000000192d3")
	if bundle.WireGuardInterfaceName(first.String()) != bundle.WireGuardInterfaceName(second.String()) {
		t.Fatal("the test IDs no longer collide")
	}
	w := newNetworkWorld(t)
	ids := []uuid.UUID{first, second, uuid.Must(uuid.NewV7())}
	w.n.SetNewID(func() uuid.UUID {
		id := ids[0]
		ids = ids[1:]
		return id
	})
	if got, err := w.n.CreateWireGuardProfile(w.admin, wireGuardInput("alpha")); err != nil || got.ID != first {
		t.Fatalf("first create %v, %v", got.ID, err)
	}
	_, err := w.n.CreateWireGuardProfile(w.admin, wireGuardInput("beta"))
	expectDetail(t, "colliding interface name", err, "conflict",
		`the new profile's interface name collides with WireGuard profile "alpha"; send the request again`)
	var rows int
	if err := w.super.QueryRow(context.Background(), `SELECT count(*) FROM network_wireguard_profile WHERE organization_id = $1`, w.org).Scan(&rows); err != nil || rows != 1 {
		t.Fatalf("%d rows, %v", rows, err)
	}
	if got := w.failedEvents(t, w.org, audit.CodeNetworkProfileCreated, "conflict"); got != 1 {
		t.Fatalf("%d refused events, want 1", got)
	}
	if _, err := w.n.CreateWireGuardProfile(w.admin, wireGuardInput("beta")); err != nil {
		t.Fatalf("third create: %v", err)
	}

	// A profile ID is a global primary key; release the one this test used for the next test.
	if err := w.n.DeleteWireGuardProfile(w.admin, first); err != nil {
		t.Fatal(err)
	}
}

// TestNetworkProfileInterfaceNamePerOrganization: the colliding pair of IDs created in two organizations gives two
// profiles; the check reads the organization's profiles only.
func TestNetworkProfileInterfaceNamePerOrganization(t *testing.T) {
	first := uuid.MustParse("0193c1a2-7b3c-7d4e-8f90-000000012156")
	second := uuid.MustParse("0193c1a2-7b3c-7d4e-8f90-0000000192d3")
	w := newNetworkWorld(t)
	pair := []uuid.UUID{first, second}
	w.n.SetNewID(func() uuid.UUID {
		id := pair[0]
		pair = pair[1:]
		return id
	})
	if _, err := w.n.CreateWireGuardProfile(w.admin, wireGuardInput("alpha")); err != nil {
		t.Fatal(err)
	}
	other := stepped(w.otherOrg(t), principal.RoleOrgAdmin)
	if _, err := w.n.CreateWireGuardProfile(other, wireGuardInput("beta")); err != nil {
		t.Fatalf("same interface name in another organization: %v", err)
	}
	// The IDs are global primary keys; release them for the next test.
	if err := w.n.DeleteWireGuardProfile(w.admin, first); err != nil {
		t.Fatal(err)
	}
	if err := w.n.DeleteWireGuardProfile(other, second); err != nil {
		t.Fatal(err)
	}
}

// TestNetworkWireGuardIPv4Only is plan M22 decisions 96 and 97 through create and update: the tunnel is IPv4 only.
func TestNetworkWireGuardIPv4Only(t *testing.T) {
	w := newNetworkWorld(t)
	base, err := w.n.CreateWireGuardProfile(w.admin, wireGuardInput("base"))
	if err != nil {
		t.Fatal(err)
	}
	refused := func(what string, mutate func(*app.WireGuardInput), detail string) {
		t.Helper()
		for _, update := range []bool{false, true} {
			in := wireGuardInput("base")
			mutate(&in)
			var err error
			if update {
				_, err = w.n.UpdateWireGuardProfile(w.admin, base.ID, in)
			} else {
				in.Name = "new-" + uuid.NewString()[:8]
				_, err = w.n.CreateWireGuardProfile(w.admin, in)
			}
			expectNetworkProblem(t, what, err, "invalid_request", http.StatusUnprocessableEntity)
			var p *problem.Error
			if errors.As(err, &p) && p.Detail != detail {
				t.Fatalf("%s: detail %q, want %q", what, p.Detail, detail)
			}
		}
	}
	refused("IPv6 DNS", func(in *app.WireGuardInput) { in.DNS = []string{"fd00::53"} }, `dns: "fd00::53" is not an IPv4 address`)
	refused("IPv6 route next to the default route", func(in *app.WireGuardInput) { in.PeerAllowedIPs = []string{"0.0.0.0/0", "::/0"} },
		`peer.allowed_ips: "::/0" is not an IPv4 CIDR in network form`)
	refused("IPv6 route next to an IPv4 one", func(in *app.WireGuardInput) { in.PeerAllowedIPs = []string{"10.0.0.0/8", "fd00::/8"} },
		`peer.allowed_ips: "fd00::/8" is not an IPv4 CIDR in network form`)
	refused("IPv4 split with autoconnect", func(in *app.WireGuardInput) {
		in.PeerAllowedIPs, in.Autoconnect = []string{"0.0.0.0/1", "128.0.0.0/1"}, true
	}, "autoconnect must be false when peer.allowed_ips cover every IPv4 address (such as 0.0.0.0/0)")

	ok := wireGuardInput("base")
	ok.DNS, ok.PeerAllowedIPs = []string{"10.0.0.1"}, []string{"0.0.0.0/0"}
	if _, err := w.n.UpdateWireGuardProfile(w.admin, base.ID, ok); err != nil {
		t.Fatalf("IPv4 DNS and default route without autoconnect: %v", err)
	}
	ok.Name = "second"
	if _, err := w.n.CreateWireGuardProfile(w.admin, ok); err != nil {
		t.Fatalf("create: %v", err)
	}
}

// TestNetworkCADeleteIgnoresRetiredDevices (PDK-1422): a retired device's leftover copy does not block deleting the CA
// certificate; a quarantined device keeps blocking.
func TestNetworkCADeleteIgnoresRetiredDevices(t *testing.T) {
	ctx := context.Background()
	w := newNetworkWorld(t)
	ca, err := w.n.CreateCACertificate(w.admin, app.CAInput{Name: "corp-ca", PEM: caPEM(t, true)})
	if err != nil {
		t.Fatal(err)
	}
	retired := w.carryCA(t, w.org, "gone-a", ca.ID)
	held := w.carryCA(t, w.org, "held", ca.ID)
	for id, state := range map[uuid.UUID]string{retired: "retired", held: "quarantined"} {
		if _, err := w.super.Exec(ctx, "UPDATE device SET state = $2 WHERE id = $1", id, state); err != nil {
			t.Fatal(err)
		}
	}
	err = w.n.DeleteCACertificate(w.admin, ca.ID)
	expectNetworkProblem(t, "delete a CA a quarantined device carries", err, "in_use", http.StatusConflict)
	var p *problem.Error
	if errors.As(err, &p) && !strings.Contains(p.Detail, "1 devices (held)") {
		t.Errorf("only the quarantined device counts: %s", p.Detail)
	}
	if _, err := w.super.Exec(ctx, "UPDATE device SET state = 'retired' WHERE id = $1", held); err != nil {
		t.Fatal(err)
	}
	if err := w.n.DeleteCACertificate(w.admin, ca.ID); err != nil {
		t.Fatalf("delete with only retired devices left: %v", err)
	}
}
