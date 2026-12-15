package compiler_test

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
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/server/internal/compiler"
	"github.com/phischl/paddock-mdm/server/internal/domain/statechange"
	"github.com/phischl/paddock-mdm/server/internal/testsupport/pgtest"
)

// wgGatewayPublic is the gateway's public WireGuard value of the tests: 32 bytes, standard base64.
const wgGatewayPublic = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="

// deviceWGPublic is a device's public WireGuard value of the tests.
const deviceWGPublic = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8="

func testCA(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "corp"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true, IsCA: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// networkWorld is a world whose compiler seals through fakeTransit and renders the real network section.
func newNetworkWorld(t *testing.T) *secretsWorld {
	t.Helper()
	tr := &fakeTransit{values: map[string]transitEntry{}}
	w := &secretsWorld{world: newWorldConfig(t, func(c *compiler.Config) { c.Secrets = tr }), transit: tr}
	// The worlds of the package share their organization: profiles left behind would reach the bundles of later tests,
	// whose compilers have no Transit client, and a Lock request would block their devices.
	t.Cleanup(func() {
		for _, table := range []string{"network_wireguard_peer", "network_wifi_profile", "network_wireguard_profile", "network_ca_certificate"} {
			w.exec("DELETE FROM "+table+" WHERE organization_id = $1", w.org)
		}
		w.exec("DELETE FROM revocation_request WHERE organization_id = $1 AND reason = $2", w.org, networkGateReason)
	})
	return w
}

// networkGateReason marks the revocation requests of these tests, so their cleanup removes exactly those.
const networkGateReason = "network gate"

func (w *secretsWorld) ca(name string, group any) uuid.UUID {
	w.t.Helper()
	id := uuid.Must(uuid.NewV7())
	w.exec(`INSERT INTO network_ca_certificate (id, organization_id, device_group_id, name, pem, fingerprint_sha256, not_after)
		VALUES ($1, $2, $3, $4, $5, 'f', now() + interval '1 day')`, id, w.org, group, name, testCA(w.t))
	return id
}

func (w *secretsWorld) wireguard(name, pool string, group any) uuid.UUID {
	w.t.Helper()
	id := uuid.Must(uuid.NewV7())
	w.exec(`INSERT INTO network_wireguard_profile (id, organization_id, device_group_id, name, address_pool, peer_public_key,
		peer_endpoint, peer_allowed_ips) VALUES ($1, $2, $3, $4, $5, $6, 'vpn.example.org:51820', '{10.0.0.0/8}')`,
		id, w.org, group, name, pool, wgGatewayPublic)
	return id
}

func (w *secretsWorld) peer(profile, dev uuid.UUID, address string, public any, epoch int64) {
	w.t.Helper()
	w.exec(`INSERT INTO network_wireguard_peer (profile_id, device_id, organization_id, address, public_key, key_epoch)
		VALUES ($1, $2, $3, $4, $5, $6)`, profile, dev, w.org, address, public, epoch)
}

func (w *secretsWorld) revocation(dev uuid.UUID, action, status string, at time.Time) uuid.UUID {
	w.t.Helper()
	id := uuid.Must(uuid.NewV7())
	if action == "self_lock" {
		w.exec(`INSERT INTO revocation_request (id, organization_id, device_id, action, status, requested_at, period_days, reason)
			VALUES ($1, $2, $3, 'self_lock', $4, $5, 7, $6)`, id, w.org, dev, status, at, networkGateReason)
		return id
	}
	w.exec(`INSERT INTO revocation_request (id, organization_id, device_id, action, status, requested_by, requested_at, reason)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`, id, w.org, dev, action, status, uuid.New(), at, networkGateReason)
	return id
}

// wireGuardOf returns the WireGuard entry of profile in dev's latest bundle, or false.
func (w *secretsWorld) wireGuardOf(dev, profile uuid.UUID) (bundle.NetworkWireGuard, bool) {
	w.t.Helper()
	w.mustCompile(statechange.ScopeOrg, w.org)
	b := w.fetch(dev)
	if b.Network == nil {
		return bundle.NetworkWireGuard{}, false
	}
	for _, g := range b.Network.WireGuard {
		if g.ID == profile.String() {
			return g, true
		}
	}
	return bundle.NetworkWireGuard{}, false
}

func codes(ws []storedWarning) []string {
	var out []string
	for _, x := range ws {
		out = append(out, x.code)
	}
	return out
}

// TestNetworkSection is plan M22 decision 29: profiles sorted by ID with secret IDs and never values, the passphrase
// sealed for the device, Wi-Fi and CA resolved by group, a WireGuard entry with key_epoch 1 and address "" without a
// peer row and the row's epoch and address once it holds a key, nothing for a device outside the audience or with an
// older agent.
func TestNetworkSection(t *testing.T) {
	w := newNetworkWorld(t)
	sid := uuid.New()
	w.store(sid, 1, "office-passphrase-marker")
	ca := w.ca("corp-ca", nil)
	psk, eap := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	w.exec(`INSERT INTO network_wifi_profile (id, organization_id, name, ssid, security, psk_secret_id)
		VALUES ($1, $2, 'office', 'Office', 'wpa_psk', $3)`, psk, w.org, sid)
	w.exec(`INSERT INTO network_wifi_profile (id, organization_id, device_group_id, name, ssid, security, eap)
		VALUES ($1, $2, $3, 'corp', 'Corp', 'wpa_eap', $4::jsonb)`, eap, w.org, w.g1,
		fmt.Sprintf(`{"method":"peap","ca_certificate_id":%q,"domain_suffix_match":"radius.example.org"}`, ca.String()))
	all := w.wireguard("vpn", "10.20.0.0/22", nil)
	scoped := w.wireguard("lab", "10.30.0.0/24", w.g2)

	d, private := w.keyedDevice(compiler.SecretsAgent)
	w.exec("INSERT INTO device_group_member (organization_id, device_group_id, device_id) VALUES ($1, $2, $3)", w.org, w.g1, d)
	old, _ := w.keyedDevice("0.1.0-alpha.12")
	w.mustCompile(statechange.ScopeOrg, w.org)

	b := w.fetch(d)
	if b.Network == nil || len(b.Network.CACertificates) != 1 || len(b.Network.WiFi) != 2 || len(b.Network.WireGuard) != 1 {
		t.Fatalf("network %+v", b.Network)
	}
	if !slices.IsSortedFunc(b.Network.WiFi, func(a, b bundle.NetworkWiFi) int { return strings.Compare(a.ID, b.ID) }) {
		t.Fatal("Wi-Fi profiles not sorted by ID")
	}
	for _, x := range b.Network.WiFi {
		if x.ID == psk.String() && x.PSKSecretID != sid.String() {
			t.Fatalf("psk profile %+v", x)
		}
		if x.ID == eap.String() && (x.EAP == nil || x.EAP.CACertificateID != ca.String()) {
			t.Fatalf("eap profile %+v", x)
		}
	}
	g := b.Network.WireGuard[0]
	if g.ID != all.String() || g.KeyEpoch != 1 || g.Address != "" || g.Peer.PublicKey != wgGatewayPublic {
		t.Fatalf("wireguard %+v", g)
	}
	if v, err := open(t, b, private, sid); err != nil || v != "office-passphrase-marker" {
		t.Fatalf("open the passphrase = %q, %v", v, err)
	}
	payload, err := bundle.Encode(*b)
	if err != nil || strings.Contains(string(payload), "office-passphrase-marker") {
		t.Fatalf("the bundle carries the value: %v", err)
	}
	if ob := w.fetch(old); ob.Network != nil || len(ob.Secrets) != 0 {
		t.Fatalf("an older agent got %+v, %d secrets", ob.Network, len(ob.Secrets))
	}

	w.peer(all, d, "10.20.0.7", deviceWGPublic, 3)
	if g, ok := w.wireGuardOf(d, all); !ok || g.KeyEpoch != 3 || g.Address != "10.20.0.7/22" {
		t.Fatalf("with a keyed peer row: %+v %v", g, ok)
	}
	w.exec("UPDATE network_wireguard_peer SET public_key = NULL, key_epoch = 4 WHERE device_id = $1", d)
	if g, ok := w.wireGuardOf(d, all); !ok || g.KeyEpoch != 4 || g.Address != "" {
		t.Fatalf("with a peer row awaiting a key: %+v %v", g, ok)
	}
	if _, ok := w.wireGuardOf(d, scoped); ok {
		t.Fatal("a device outside the audience got the profile")
	}
	w.exec("INSERT INTO device_group_member (organization_id, device_group_id, device_id) VALUES ($1, $2, $3)", w.org, w.g2, d)
	if g, ok := w.wireGuardOf(d, scoped); !ok || g.KeyEpoch != 1 {
		t.Fatalf("after joining the group: %+v %v", g, ok)
	}
	w.exec("UPDATE network_wireguard_peer SET admin_revoked_at = now() WHERE device_id = $1", d)
	if _, ok := w.wireGuardOf(d, all); ok {
		t.Fatal("an administrator-revoked peer got the profile")
	}
}

// TestNetworkLockBlock is decision 58 in the compiler: a Lock or Destroy request that is not cancelled and was
// recorded after the row's lock_cleared_at takes the WireGuard entry away; a cancelled one, an older one and any
// self-lock do not.
func TestNetworkLockBlock(t *testing.T) {
	w := newNetworkWorld(t)
	profile := w.wireguard("vpn", "10.20.0.0/22", nil)
	now := time.Now()
	for _, tc := range []struct {
		action, status string
		cleared        bool
		blocked        bool
	}{
		{"lock", "requested", false, true},
		{"lock", "approved", false, true},
		{"lock", "issued", false, true},
		{"lock", "delivered", false, true},
		{"lock", "confirmed", false, true},
		{"lock", "rejected", false, true},
		{"lock", "failed", false, true},
		{"lock", "expired", false, true},
		{"lock", "cancelled", false, false},
		{"destroy", "requested", false, true},
		{"destroy", "confirmed", false, true},
		{"destroy", "cancelled", false, false},
		{"lock", "confirmed", true, false},
		{"self_lock", "requested", false, false},
		{"self_lock", "confirmed", false, false},
	} {
		t.Run(tc.action+"/"+tc.status, func(t *testing.T) {
			d, _ := w.keyedDevice(compiler.SecretsAgent)
			w.peer(profile, d, fmt.Sprintf("10.20.0.%d", 2+w.peers(profile)), "device-"+d.String(), 1)
			if tc.cleared {
				w.exec("UPDATE network_wireguard_peer SET lock_cleared_at = $2 WHERE device_id = $1", d, now)
			}
			w.revocation(d, tc.action, tc.status, now.Add(-time.Minute))
			if _, ok := w.wireGuardOf(d, profile); ok == tc.blocked {
				t.Fatalf("entry present %v, want blocked %v", ok, tc.blocked)
			}
		})
	}
	d, _ := w.keyedDevice(compiler.SecretsAgent)
	w.revocation(d, "lock", "requested", now)
	if _, ok := w.wireGuardOf(d, profile); ok {
		t.Fatal("a device without a peer row and an open Lock got the profile")
	}
}

func (w *secretsWorld) peers(profile uuid.UUID) int {
	w.t.Helper()
	var n int
	if err := w.super.QueryRow(context.Background(), "SELECT count(*) FROM network_wireguard_peer WHERE profile_id = $1", profile).Scan(&n); err != nil {
		w.t.Fatal(err)
	}
	return n
}

// TestNetworkWarnings: a pool without a free address renders the entry with address "" and address_pool_exhausted,
// two groups' CA certificates of one name are a conflict, and an EAP profile whose CA does not apply is left out.
func TestNetworkWarnings(t *testing.T) {
	w := newNetworkWorld(t)
	full := w.wireguard("small", "10.40.0.0/28", nil)
	for i := range 13 {
		other := w.device("active")
		w.peer(full, other, fmt.Sprintf("10.40.0.%d", i+2), nil, 1)
	}
	w.ca("corp-ca", w.g1)
	w.ca("corp-ca", w.g2)
	lab := w.ca("lab-ca", w.g2)
	w.exec(`INSERT INTO network_wifi_profile (id, organization_id, name, ssid, security, eap)
		VALUES ($1, $2, 'lab', 'Lab', 'wpa_eap', $3::jsonb)`, uuid.Must(uuid.NewV7()), w.org,
		fmt.Sprintf(`{"method":"ttls","ca_certificate_id":%q,"domain_suffix_match":"radius.example.org"}`, lab.String()))
	d, _ := w.keyedDevice(compiler.SecretsAgent)
	w.exec("INSERT INTO device_group_member (organization_id, device_group_id, device_id) VALUES ($1, $2, $3)", w.org, w.g1, d)
	w.mustCompile(statechange.ScopeOrg, w.org)
	b := w.fetch(d)
	if b.Network == nil || len(b.Network.WireGuard) != 1 || b.Network.WireGuard[0].Address != "" || len(b.Network.WiFi) != 0 {
		t.Fatalf("network %+v", b.Network)
	}
	got := codes(w.warnings(d))
	for _, want := range []string{compiler.WarningAddressPoolExhausted, compiler.WarningNetworkCAMissing} {
		if !slices.Contains(got, want) {
			t.Errorf("warnings %v, want %s", got, want)
		}
	}
	w.exec("INSERT INTO device_group_member (organization_id, device_group_id, device_id) VALUES ($1, $2, $3)", w.org, w.g2, d)
	w.mustCompile(statechange.ScopeOrg, w.org)
	if got := codes(w.warnings(d)); !slices.Contains(got, compiler.WarningNetworkProfileConflict) || slices.Contains(got, compiler.WarningNetworkCAMissing) {
		t.Fatalf("warnings in both groups %v", got)
	}
}

// TestCompilerRevocationColumns is the grant of plan M22 §6.3: the compiler role reads the five granted columns of
// revocation_request of its own organization and is refused the envelope.
func TestCompilerRevocationColumns(t *testing.T) {
	w := newNetworkWorld(t)
	d := w.device("active")
	w.revocation(d, "lock", "requested", time.Now())
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, pgtest.SharedPaddock(t).Compiler)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(ctx) }()
	query := func(org uuid.UUID, sql string) (int, error) {
		tx, err := conn.Begin(ctx)
		if err != nil {
			return 0, err
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if _, err := tx.Exec(ctx, "SELECT set_config('paddock.org_id', $1, true)", org.String()); err != nil {
			return 0, err
		}
		rows, err := tx.Query(ctx, sql)
		if err != nil {
			return 0, err
		}
		n := 0
		for rows.Next() {
			n++
		}
		rows.Close()
		return n, rows.Err()
	}
	five := "SELECT organization_id, device_id, action, status, requested_at FROM revocation_request"
	if n, err := query(w.org, five); err != nil || n != 1 {
		t.Fatalf("the five columns: %d rows, %v", n, err)
	}
	if n, err := query(uuid.New(), five); err != nil || n != 0 {
		t.Fatalf("another organization: %d rows, %v", n, err)
	}
	for _, column := range []string{"envelope", "reason", "rejection", "id"} {
		_, err := query(w.org, "SELECT "+column+" FROM revocation_request")
		var pg *pgconn.PgError
		if !errors.As(err, &pg) || pg.Code != "42501" {
			t.Errorf("%s: %v, want permission denied", column, err)
		}
	}
}

func (w *secretsWorld) pskWiFi(name string, group any, secret uuid.UUID) {
	w.t.Helper()
	w.exec(`INSERT INTO network_wifi_profile (id, organization_id, device_group_id, name, ssid, security, psk_secret_id)
		VALUES ($1, $2, $3, $4, 'Office', 'wpa_psk', $5)`, uuid.Must(uuid.NewV7()), w.org, group, name, secret)
}

// expectHeld fails unless dev kept bundle version seq without Wi-Fi profiles and has a secrets_held warning for reason.
func (w *secretsWorld) expectHeld(dev uuid.UUID, seq int64, reason string) {
	w.t.Helper()
	if got := w.version(dev); got != seq {
		w.t.Fatalf("%s: bundle %d published, want %d kept", reason, got, seq)
	}
	if b := w.fetch(dev); b.Network == nil || len(b.Network.WiFi) != 0 || len(b.Network.CACertificates) != 1 {
		w.t.Fatalf("%s: network %+v", reason, b.Network)
	}
	for _, x := range w.warnings(dev) {
		if x.code == compiler.WarningSecretsHeld && x.params["reason"] == reason && strings.HasPrefix(fmt.Sprint(x.params["resource_id"]), "wifi:") {
			return
		}
	}
	w.t.Fatalf("%s: warnings %+v, want secrets_held", reason, w.warnings(dev))
}

// TestNetworkSecretsHold is the ticket addendum of PDK-1187 (design contract point 8): a network profile whose secret
// cannot be sealed for a device never leaves the device; the device keeps its current bundle with secrets_held, for
// each reason: no encryption key, a key the value cannot be sealed to, a secret Transit refuses, more secrets than a
// bundle carries.
func TestNetworkSecretsHold(t *testing.T) {
	w := newNetworkWorld(t)
	w.ca("corp-ca", nil)
	noKey, _ := w.keyedDevice(compiler.SecretsAgent)
	w.exec("UPDATE device SET secrets_public_key = NULL WHERE id = $1", noKey)
	badKey, _ := w.keyedDevice(compiler.SecretsAgent)
	w.exec("UPDATE device SET secrets_public_key = $2 WHERE id = $1", badKey, make([]byte, 32))
	refusedFor, _ := w.keyedDevice(compiler.SecretsAgent)
	w.exec("INSERT INTO device_group_member (organization_id, device_group_id, device_id) VALUES ($1, $2, $3)", w.org, w.g1, refusedFor)
	w.mustCompile(statechange.ScopeOrg, w.org)
	seqs := map[uuid.UUID]int64{noKey: w.version(noKey), badKey: w.version(badKey), refusedFor: w.version(refusedFor)}

	sid, refused := uuid.New(), uuid.New()
	w.store(sid, 1, "office-passphrase")
	w.exec(`INSERT INTO config_secret (id, organization_id, name, ciphertext) VALUES ($1, $2, 'refused', 'vault:v1:not-for-this-context')`,
		refused, w.org)
	w.pskWiFi("office", nil, sid)
	w.pskWiFi("office", w.g1, refused)
	w.mustCompile(statechange.ScopeOrg, w.org)
	w.expectHeld(noKey, seqs[noKey], compiler.WarningSecretsUnsupported)
	w.expectHeld(badKey, seqs[badKey], compiler.WarningSecretsKeyInvalid)
	w.expectHeld(refusedFor, seqs[refusedFor], compiler.WarningSecretsUnavailable)

	t.Run("more secrets than a bundle carries", func(t *testing.T) {
		w := newNetworkWorld(t)
		w.ca("corp-ca", nil)
		d, _ := w.keyedDevice(compiler.SecretsAgent)
		w.mustCompile(statechange.ScopeDevice, d)
		seq := w.version(d)
		for i := range bundle.MaxSecrets + 1 {
			id := uuid.New()
			w.store(id, 1, fmt.Sprintf("value-%d", i))
			w.pskWiFi(fmt.Sprintf("wifi-%03d", i), nil, id)
		}
		w.mustCompile(statechange.ScopeDevice, d)
		w.expectHeld(d, seq, compiler.WarningSecretsTruncated)
	})
}
