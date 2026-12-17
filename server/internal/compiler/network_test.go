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
	"maps"
	"math/big"
	"reflect"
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
		for _, table := range []string{"device_vpn_clearance", "network_wireguard_peer", "network_wifi_profile", "network_wireguard_profile", "network_ca_certificate"} {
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

// TestNetworkLockBlock is decisions 58 and 98 in the compiler: a Lock or Destroy request that is not cancelled and
// whose ID the device's clearance does not hold takes the WireGuard entry away, whatever its requested_at says; a
// cancelled one, a cleared one and any self-lock do not, and a request recorded after a clear blocks again.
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
			id := w.revocation(d, tc.action, tc.status, now.Add(-time.Minute))
			if tc.cleared {
				w.clear(d, id)
			}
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

	t.Run("a request recorded after a clear, with an older requested_at", func(t *testing.T) {
		d, _ := w.keyedDevice(compiler.SecretsAgent)
		w.peer(profile, d, fmt.Sprintf("10.20.0.%d", 2+w.peers(profile)), "device-"+d.String(), 1)
		w.clear(d, w.revocation(d, "lock", "expired", now))
		if _, ok := w.wireGuardOf(d, profile); !ok {
			t.Fatal("a cleared Lock still blocks")
		}
		w.revocation(d, "lock", "requested", now.Add(-time.Hour))
		if _, ok := w.wireGuardOf(d, profile); ok {
			t.Fatal("a Lock recorded after the clear did not block")
		}
	})
}

// clear stores ids as the device's VPN clearance, as ReinstateDevice does (decision 98).
func (w *secretsWorld) clear(dev uuid.UUID, ids ...uuid.UUID) {
	w.t.Helper()
	w.exec(`INSERT INTO device_vpn_clearance (device_id, organization_id, cleared_request_ids) VALUES ($1, $2, $3)
		ON CONFLICT (device_id) DO UPDATE SET cleared_request_ids = EXCLUDED.cleared_request_ids`, dev, w.org, ids)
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

// TestCompilerRevocationColumns is the grant of plan M22 §6.3 and main §M27, as decision 98 point 10 changed it (id
// instead of requested_at): the compiler role reads the five granted columns of revocation_request of its own
// organization only, fails closed without an organization context, is refused
// every other column (the envelope among them) and any write, and cannot read the step-up tokens of
// revocation_approval.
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
		if org != uuid.Nil {
			if _, err := tx.Exec(ctx, "SELECT set_config('paddock.org_id', $1, true)", org.String()); err != nil {
				return 0, err
			}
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
	five := "SELECT organization_id, device_id, action, status, id FROM revocation_request"
	if n, err := query(w.org, five); err != nil || n != 1 {
		t.Fatalf("the five columns: %d rows, %v", n, err)
	}
	if n, err := query(uuid.New(), five); err != nil || n != 0 {
		t.Fatalf("another organization: %d rows, %v", n, err)
	}
	if _, err := query(uuid.Nil, five); err == nil {
		t.Fatal("read without an organization context, want the policy to fail closed")
	}
	refused := func(what, sql string) {
		t.Helper()
		_, err := query(w.org, sql)
		var pg *pgconn.PgError
		if !errors.As(err, &pg) || pg.Code != "42501" {
			t.Errorf("%s: %v, want permission denied", what, err)
		}
	}
	for _, column := range []string{"envelope", "reason", "rejection", "requested_at", "requested_by", "result", "volumes", "expires_at"} {
		refused(column, "SELECT "+column+" FROM revocation_request")
	}
	refused("update", "UPDATE revocation_request SET status = 'cancelled'")
	refused("delete", "DELETE FROM revocation_request")
	refused("insert", fmt.Sprintf(`INSERT INTO revocation_request (id, organization_id, device_id, action, status)
		VALUES ('%s', '%s', '%s', 'lock', 'requested')`, uuid.New(), w.org, d))
	refused("step-up token", "SELECT stepup_id_token FROM revocation_approval")
	refused("step-up jti", "SELECT stepup_jti FROM revocation_approval")

	// Decision 98 point 10: the compiler reads the device's VPN clearance and never writes it.
	w.clear(d, uuid.New())
	clearance := "SELECT device_id, cleared_request_ids FROM device_vpn_clearance"
	if n, err := query(w.org, clearance); err != nil || n != 1 {
		t.Fatalf("the clearance: %d rows, %v", n, err)
	}
	if n, err := query(uuid.New(), clearance); err != nil || n != 0 {
		t.Fatalf("the clearance of another organization: %d rows, %v", n, err)
	}
	if _, err := query(uuid.Nil, clearance); err == nil {
		t.Fatal("clearance read without an organization context, want the policy to fail closed")
	}
	refused("clearance update", "UPDATE device_vpn_clearance SET cleared_request_ids = '{}'")
	refused("clearance delete", "DELETE FROM device_vpn_clearance")
	refused("clearance insert", fmt.Sprintf(`INSERT INTO device_vpn_clearance (device_id, organization_id, cleared_request_ids)
		VALUES ('%s', '%s', '{}')`, w.device("active"), w.org))
}

func (w *secretsWorld) pskWiFi(name string, group any, secret uuid.UUID) uuid.UUID {
	w.t.Helper()
	id := uuid.Must(uuid.NewV7())
	w.exec(`INSERT INTO network_wifi_profile (id, organization_id, device_group_id, name, ssid, security, psk_secret_id)
		VALUES ($1, $2, $3, $4, 'Office', 'wpa_psk', $5)`, id, w.org, group, name, secret)
	return id
}

func (w *secretsWorld) join(dev, group uuid.UUID) {
	w.t.Helper()
	w.exec("INSERT INTO device_group_member (organization_id, device_group_id, device_id) VALUES ($1, $2, $3)", w.org, group, dev)
}

func wifiRes(id uuid.UUID) string { return "network:wifi:" + id.String() }

func wireGuardRes(id uuid.UUID) string { return "network:wireguard:" + id.String() }

// carriedWarnings maps the resource_id of dev's secrets_carried warnings to their reason, and the other warnings' codes
// to their resource_id.
func (w *secretsWorld) secretWarnings(dev uuid.UUID) (carried map[string]string, other map[string]string) {
	w.t.Helper()
	carried, other = map[string]string{}, map[string]string{}
	for _, x := range w.warnings(dev) {
		res := fmt.Sprint(x.params["resource_id"])
		if x.code == compiler.WarningSecretsCarried {
			carried[res] = fmt.Sprint(x.params["reason"])
		} else if strings.HasPrefix(x.code, "secrets_") {
			other[res] = x.code
		}
	}
	return carried, other
}

// networkCarry is a world with a group-scoped Wi-Fi profile and a WireGuard profile that both name secret sid, a device
// had in the group that published both, and a device never outside the group with no network entry.
type networkCarry struct {
	*secretsWorld
	sid, wifi, wg uuid.UUID
	had, never    uuid.UUID
	seq           int64
	oldWiFi       bundle.NetworkWiFi
	oldWireGuard  bundle.NetworkWireGuard
	oldSecrets    []bundle.Secret
	hadPrivate    []byte
}

func newNetworkCarry(t *testing.T) *networkCarry {
	t.Helper()
	w := &networkCarry{secretsWorld: newNetworkWorld(t), sid: uuid.New()}
	w.store(w.sid, 1, "office-passphrase-marker")
	w.wifi = w.pskWiFi("office", w.g1, w.sid)
	w.wg = w.wireguard("vpn", "10.20.0.0/22", w.g1)
	w.exec("UPDATE network_wireguard_profile SET preshared_key_secret_id = $2 WHERE id = $1", w.wg, w.sid)
	w.had, w.hadPrivate = w.keyedDevice(compiler.SecretsAgent)
	w.join(w.had, w.g1)
	w.never, _ = w.keyedDevice(compiler.SecretsAgent)
	w.mustCompile(statechange.ScopeOrg, w.org)
	b := w.fetch(w.had)
	if b.Network == nil || len(b.Network.WiFi) != 1 || len(b.Network.WireGuard) != 1 || len(b.Secrets) != 1 {
		t.Fatalf("first publish: network %+v, secrets %+v", b.Network, b.Secrets)
	}
	w.seq, w.oldWiFi, w.oldWireGuard, w.oldSecrets = w.version(w.had), b.Network.WiFi[0], b.Network.WireGuard[0], b.Secrets
	if _, _, ok := w.copyOf(w.had, wifiRes(w.wifi)); !ok {
		t.Fatal("no copy of the published Wi-Fi profile")
	}
	if _, _, ok := w.copyOf(w.had, wireGuardRes(w.wg)); !ok {
		t.Fatal("no copy of the published WireGuard profile")
	}
	if nb := w.fetch(w.never); nb.Network != nil {
		t.Fatalf("a device outside the group got %+v", nb.Network)
	}
	return w
}

// refuse makes sid a secret Transit refuses to decrypt (secrets_unavailable).
func (w *networkCarry) refuse() {
	w.exec("UPDATE config_secret SET version = 2, ciphertext = 'vault:v1:refused' WHERE id = $1", w.sid)
}

// expectCarried fails unless had published a new bundle with its new managed host name (the concurrent change) and whose
// Wi-Fi and WireGuard entries and secrets are exactly those of the first publish, with secrets_carried for reason.
func (w *networkCarry) expectCarried(reason string) {
	t := w.t
	t.Helper()
	b := w.fetch(w.had)
	if got := w.version(w.had); got <= w.seq {
		t.Fatalf("the bundle was held: seq %d, warnings %+v", got, w.warnings(w.had))
	}
	if b.Hostname == nil || b.Hostname.Name != "carrying-host" {
		t.Fatalf("the concurrent host name change was not published: %+v", b.Hostname)
	}
	if b.Network == nil || len(b.Network.WiFi) != 1 || len(b.Network.WireGuard) != 1 ||
		!reflect.DeepEqual(b.Network.WiFi[0], w.oldWiFi) || !reflect.DeepEqual(b.Network.WireGuard[0], w.oldWireGuard) {
		t.Fatalf("network %+v, want the published Wi-Fi %+v and WireGuard %+v", b.Network, w.oldWiFi, w.oldWireGuard)
	}
	if !slices.Equal(b.Secrets, w.oldSecrets) {
		t.Fatalf("secrets %+v, want the published %+v", b.Secrets, w.oldSecrets)
	}
	carried, other := w.secretWarnings(w.had)
	want := map[string]string{wifiRes(w.wifi): reason, wireGuardRes(w.wg): reason}
	if !maps.Equal(carried, want) || len(other) != 0 {
		t.Fatalf("carried %v (want %v), other secret warnings %v", carried, want, other)
	}
}

// expectLeftOut fails unless dev has neither network profile and the warning code for each.
func (w *networkCarry) expectLeftOut(dev uuid.UUID, code string) {
	t := w.t
	t.Helper()
	if b := w.fetch(dev); b.Network != nil && len(b.Network.WiFi)+len(b.Network.WireGuard) != 0 {
		t.Fatalf("network %+v", b.Network)
	}
	carried, other := w.secretWarnings(dev)
	want := map[string]string{wifiRes(w.wifi): code, wireGuardRes(w.wg): code}
	if len(carried) != 0 || !maps.Equal(other, want) {
		t.Fatalf("carried %v, other %v (want %v)", carried, other, want)
	}
	if _, _, ok := w.copyOf(dev, wifiRes(w.wifi)); ok {
		t.Fatal("a copy of a profile the device did not get")
	}
}

// TestNetworkSecretsCarry is plan M22 decisions 87, 88 and 91 for every carryable reason: a device whose last
// published bundle has the Wi-Fi and WireGuard profiles keeps them exactly as published (also after their SSID and
// endpoint changed) with secrets_carried while a concurrent change of the device's managed host name is published; a device that never had
// them gets neither, with the reason's warning. A key the value cannot be sealed to is a key the device replaced, so
// its carry reason is key_changed (PDK-1186). Once the secret can be sealed again the current version is published.
func TestNetworkSecretsCarry(t *testing.T) {
	for _, tc := range []struct {
		name, code, reason string
		cause              func(w *networkCarry)
	}{
		{"unsupported", compiler.WarningSecretsUnsupported, compiler.WarningSecretsUnsupported, func(w *networkCarry) {
			w.exec("UPDATE device SET secrets_public_key = NULL WHERE id = ANY($1)", []uuid.UUID{w.had, w.never})
		}},
		{"key invalid", compiler.WarningSecretsKeyInvalid, "key_changed", func(w *networkCarry) {
			w.exec("UPDATE device SET secrets_public_key = $2 WHERE id = ANY($1)", []uuid.UUID{w.had, w.never}, make([]byte, 32))
		}},
		{"unavailable", compiler.WarningSecretsUnavailable, compiler.WarningSecretsUnavailable, func(w *networkCarry) { w.refuse() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newNetworkCarry(t)
			tc.cause(w)
			w.join(w.never, w.g1)
			w.exec("UPDATE device SET name = 'carrying-host' WHERE id = $1", w.had)
			w.exec("UPDATE network_wifi_profile SET ssid = 'Moved' WHERE id = $1", w.wifi)
			w.exec("UPDATE network_wireguard_profile SET peer_endpoint = 'vpn2.example.org:51820' WHERE id = $1", w.wg)
			w.mustCompile(statechange.ScopeOrg, w.org)
			w.expectCarried(tc.reason)
			w.expectLeftOut(w.never, tc.code)
		})
	}

	t.Run("fixed", func(t *testing.T) {
		w := newNetworkCarry(t)
		w.refuse()
		w.exec("UPDATE network_wifi_profile SET ssid = 'Moved' WHERE id = $1", w.wifi)
		w.mustCompile(statechange.ScopeOrg, w.org)
		if b := w.fetch(w.had); b.Network == nil || len(b.Network.WiFi) != 1 || b.Network.WiFi[0].SSID != "Office" {
			t.Fatalf("carried: %+v", b.Network)
		}
		w.store(w.sid, 3, "new-passphrase-marker")
		w.mustCompile(statechange.ScopeOrg, w.org)
		b := w.fetch(w.had)
		if b.Network == nil || len(b.Network.WiFi) != 1 || b.Network.WiFi[0].SSID != "Moved" {
			t.Fatalf("after the fix: %+v", b.Network)
		}
		if v, err := open(t, b, w.hadPrivate, w.sid); err != nil || v != "new-passphrase-marker" {
			t.Fatalf("after the fix: %q, %v", v, err)
		}
		if carried, other := w.secretWarnings(w.had); len(carried)+len(other) != 0 {
			t.Fatalf("after the fix: carried %v, other %v", carried, other)
		}
	})
}

// TestNetworkNeverCarried is plan M22 decisions 87 and 90: an agent older than secretsAgent gets no profile that names a
// secret, with secrets_unsupported, even with a copy; a deleted profile, a device taken out of the audience, a revoked
// WireGuard peer and a Lock request remove the entries of a device that carries them, never carried.
func TestNetworkNeverCarried(t *testing.T) {
	t.Run("older agent", func(t *testing.T) {
		w := newNetworkCarry(t)
		w.exec("UPDATE device_status SET agent_version = '0.1.0-alpha.12' WHERE device_id = $1", w.had)
		w.mustCompile(statechange.ScopeOrg, w.org)
		b := w.fetch(w.had)
		if b.Network != nil || len(b.Secrets) != 0 {
			t.Fatalf("an older agent got %+v, %d secrets", b.Network, len(b.Secrets))
		}
		carried, other := w.secretWarnings(w.had)
		want := map[string]string{wifiRes(w.wifi): compiler.WarningSecretsUnsupported, wireGuardRes(w.wg): compiler.WarningSecretsUnsupported}
		if len(carried) != 0 || !maps.Equal(other, want) {
			t.Fatalf("carried %v, other %v", carried, other)
		}
		if _, _, ok := w.copyOf(w.had, wifiRes(w.wifi)); ok {
			t.Fatal("the copy outlived the publish without the profile")
		}
	})

	for _, tc := range []struct {
		name    string
		remove  func(w *networkCarry)
		wifiToo bool
	}{
		{"deleted profiles", func(w *networkCarry) {
			w.exec("DELETE FROM network_wifi_profile WHERE id = $1", w.wifi)
			w.exec("DELETE FROM network_wireguard_profile WHERE id = $1", w.wg)
		}, true},
		{"out of the audience", func(w *networkCarry) {
			w.exec("DELETE FROM device_group_member WHERE device_id = $1", w.had)
		}, true},
		{"revoked peer", func(w *networkCarry) {
			w.peer(w.wg, w.had, "10.20.0.9", deviceWGPublic, 1)
			w.exec("UPDATE network_wireguard_peer SET admin_revoked_at = now() WHERE device_id = $1", w.had)
		}, false},
		{"lock", func(w *networkCarry) { w.revocation(w.had, "lock", "requested", time.Now()) }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newNetworkCarry(t)
			w.refuse()
			w.mustCompile(statechange.ScopeOrg, w.org)
			if carried, _ := w.secretWarnings(w.had); len(carried) != 2 {
				t.Fatalf("not carrying: %v", carried)
			}
			tc.remove(w)
			w.mustCompile(statechange.ScopeOrg, w.org)
			b := w.fetch(w.had)
			if b.Network != nil && len(b.Network.WireGuard) != 0 {
				t.Fatalf("the WireGuard entry was carried: %+v", b.Network)
			}
			if _, _, ok := w.copyOf(w.had, wireGuardRes(w.wg)); ok {
				t.Fatal("the WireGuard copy outlived the removal")
			}
			carried, _ := w.secretWarnings(w.had)
			if _, ok := carried[wireGuardRes(w.wg)]; ok {
				t.Fatalf("secrets_carried for the removed WireGuard entry: %v", carried)
			}
			if !tc.wifiToo {
				return
			}
			if b.Network != nil {
				t.Fatalf("the Wi-Fi entry was carried: %+v", b.Network)
			}
			if _, _, ok := w.copyOf(w.had, wifiRes(w.wifi)); ok {
				t.Fatal("the Wi-Fi copy outlived the removal, so its secret could never be deleted")
			}
			if len(carried) != 0 {
				t.Fatalf("secrets_carried for removed entries: %v", carried)
			}
		})
	}

	// 257 profiles, the first two sharing a secret, fill a bundle's 256 secrets. When the first gets a secret of its
	// own, the copies need 257: the last profile, which the device has, is dropped with secrets_truncated.
	t.Run("truncated", func(t *testing.T) {
		w := newNetworkWorld(t)
		shared := uuid.New()
		w.store(shared, 1, "shared-marker")
		d, _ := w.keyedDevice(compiler.SecretsAgent)
		ids := []uuid.UUID{w.pskWiFi("wifi-000", nil, shared), w.pskWiFi("wifi-001", nil, shared)}
		for i := 2; i <= bundle.MaxSecrets; i++ {
			sid := uuid.New()
			w.store(sid, 1, fmt.Sprintf("value-%d", i))
			ids = append(ids, w.pskWiFi(fmt.Sprintf("wifi-%03d", i), nil, sid))
		}
		w.mustCompile(statechange.ScopeDevice, d)
		if b := w.fetch(d); b.Network == nil || len(b.Network.WiFi) != bundle.MaxSecrets+1 || len(b.Secrets) != bundle.MaxSecrets {
			t.Fatalf("first publish: %d secrets", len(w.fetch(d).Secrets))
		}
		own := uuid.New()
		w.store(own, 1, "own-marker")
		w.exec("UPDATE network_wifi_profile SET psk_secret_id = $2 WHERE id = $1", ids[0], own)
		w.mustCompile(statechange.ScopeDevice, d)
		last := ids[len(ids)-1]
		b := w.fetch(d)
		if len(b.Network.WiFi) != bundle.MaxSecrets || slices.ContainsFunc(b.Network.WiFi, func(x bundle.NetworkWiFi) bool { return x.ID == last.String() }) {
			t.Fatalf("%d Wi-Fi entries, the last one present", len(b.Network.WiFi))
		}
		carried, other := w.secretWarnings(d)
		if len(carried) != 0 || !maps.Equal(other, map[string]string{wifiRes(last): compiler.WarningSecretsTruncated}) {
			t.Fatalf("carried %v, other %v", carried, other)
		}
	})
}

// TestNetworkResolutionSwitch is plan M22 decision 88: a device-group Wi-Fi profile of the same name takes over from
// the organization's; while it cannot be sealed, a device that has the organization's profile keeps it with
// secrets_carried under the old resource ID and the new one is left out with its reason, a device that had neither
// gets none; once the new one seals it replaces the old one.
func TestNetworkResolutionSwitch(t *testing.T) {
	w := newNetworkWorld(t)
	sid := uuid.New()
	w.store(sid, 1, "org-marker")
	orgWiFi := w.pskWiFi("office", nil, sid)
	had, _ := w.keyedDevice(compiler.SecretsAgent)
	w.join(had, w.g1)
	w.mustCompile(statechange.ScopeOrg, w.org)
	old := w.fetch(had).Network.WiFi[0]

	refused := w.refusedSecret()
	groupWiFi := w.pskWiFi("office", w.g1, refused)
	fresh, _ := w.keyedDevice(compiler.SecretsAgent)
	w.join(fresh, w.g1)
	w.mustCompile(statechange.ScopeOrg, w.org)
	b := w.fetch(had)
	if b.Network == nil || len(b.Network.WiFi) != 1 || !reflect.DeepEqual(b.Network.WiFi[0], old) {
		t.Fatalf("switch: network %+v, want the organization's %+v", b.Network, old)
	}
	carried, other := w.secretWarnings(had)
	if !maps.Equal(carried, map[string]string{wifiRes(orgWiFi): compiler.WarningSecretsUnavailable}) ||
		!maps.Equal(other, map[string]string{wifiRes(groupWiFi): compiler.WarningSecretsUnavailable}) {
		t.Fatalf("switch: carried %v, other %v", carried, other)
	}
	if fb := w.fetch(fresh); fb.Network != nil {
		t.Fatalf("a device that had neither got %+v", fb.Network)
	}

	w.store(refused, 2, "group-marker")
	w.mustCompile(statechange.ScopeOrg, w.org)
	b = w.fetch(had)
	if b.Network == nil || len(b.Network.WiFi) != 1 || b.Network.WiFi[0].ID != groupWiFi.String() {
		t.Fatalf("after the seal: network %+v", b.Network)
	}
	if carried, other := w.secretWarnings(had); len(carried)+len(other) != 0 {
		t.Fatalf("after the seal: carried %v, other %v", carried, other)
	}
	if _, _, ok := w.copyOf(had, wifiRes(orgWiFi)); ok {
		t.Fatal("the copy of the replaced profile outlived it")
	}
}

// TestNetworkBadKeyIsolated: a device whose reported key is a low-order point gets its bundle without the Wi-Fi profile
// and with secrets_key_invalid, and never keeps another device of the organization from getting its own bundle with
// the profile and a value it can open (main §M22).
func TestNetworkBadKeyIsolated(t *testing.T) {
	w := newNetworkWorld(t)
	sid := uuid.New()
	w.store(sid, 1, "office-passphrase-marker")
	wifi := w.pskWiFi("office", nil, sid)
	bad, _ := w.keyedDevice(compiler.SecretsAgent)
	w.exec("UPDATE device SET secrets_public_key = $2 WHERE id = $1", bad, make([]byte, 32))
	good, private := w.keyedDevice(compiler.SecretsAgent)
	w.mustCompile(statechange.ScopeOrg, w.org)

	b := w.fetch(good)
	if b.Network == nil || len(b.Network.WiFi) != 1 || b.Network.WiFi[0].ID != wifi.String() {
		t.Fatalf("the good device: network %+v", b.Network)
	}
	if v, err := open(t, b, private, sid); err != nil || v != "office-passphrase-marker" {
		t.Fatalf("the good device opens %q, %v", v, err)
	}
	if w.version(bad) != 1 {
		t.Fatalf("the device with the bad key has bundle %d, want its first one", w.version(bad))
	}
	if bb := w.fetch(bad); bb.Network != nil || len(bb.Secrets) != 0 {
		t.Fatalf("the device with the bad key got %+v, %d secrets", bb.Network, len(bb.Secrets))
	}
	if _, other := w.secretWarnings(bad); !maps.Equal(other, map[string]string{wifiRes(wifi): compiler.WarningSecretsKeyInvalid}) {
		t.Fatalf("the device with the bad key: warnings %v", other)
	}
	if carried, other := w.secretWarnings(good); len(carried)+len(other) != 0 {
		t.Fatalf("the good device: carried %v, other %v", carried, other)
	}
}
