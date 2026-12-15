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
