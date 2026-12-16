package app_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/phischl/paddock-mdm/pkg/protocol"
	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/ingest"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
	"github.com/phischl/paddock-mdm/server/internal/platform/httpx"
	"github.com/phischl/paddock-mdm/server/internal/principal"
	"github.com/phischl/paddock-mdm/server/internal/problem"
	"github.com/phischl/paddock-mdm/server/internal/testsupport/pgtest"
)

// peersWorld runs the administrator's use cases as paddock_api and the check-ins as paddock_worker, as in production,
// so every grant the WireGuard peers need is exercised.
type peersWorld struct {
	harness
	t        *testing.T
	peers    *app.NetworkPeers
	profiles *app.NetworkProfiles
	devices  *app.Devices
	reports  *app.DeviceReports
	admin    context.Context
}

func newPeersWorld(t *testing.T) *peersWorld {
	t.Helper()
	h := newHarness(t)
	env := pgtest.SharedPaddock(t)
	ctx := context.Background()
	worker, err := db.NewOrgPool(ctx, env.Worker, db.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(worker.Close)
	platform, err := db.NewPlatformPool(ctx, env.Platform, db.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(platform.Close)
	workerRunner := app.NewActionRunner(worker, platform, httpx.RequestID)
	return &peersWorld{harness: h, t: t, peers: app.NewNetworkPeers(h.runner, h.orgPool), profiles: app.NewNetworkProfiles(h.runner, h.orgPool),
		devices: app.NewDevices(h.runner, h.orgPool, nil), reports: app.NewDeviceReports(workerRunner, worker),
		admin: stepped(h.org, principal.RoleOrgAdmin)}
}

func peerKey(b byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)) }

func (w *peersWorld) exec(sql string, args ...any) {
	w.t.Helper()
	if _, err := w.super.Exec(context.Background(), sql, args...); err != nil {
		w.t.Fatal(err)
	}
}

func (w *peersWorld) count(sql string, args ...any) int {
	w.t.Helper()
	var n int
	if err := w.super.QueryRow(context.Background(), sql, args...).Scan(&n); err != nil {
		w.t.Fatal(err)
	}
	return n
}

func (w *peersWorld) device(hostname string) uuid.UUID {
	w.t.Helper()
	id := uuid.Must(uuid.NewV7())
	w.exec("INSERT INTO device (id, organization_id, hostname, state) VALUES ($1, $2, $3, 'active')", id, w.org, hostname+"-"+id.String()[30:])
	return id
}

func (w *peersWorld) profile(pool string, group *uuid.UUID) uuid.UUID {
	w.t.Helper()
	in := wireGuardInput("vpn-" + uuid.NewString()[:8])
	in.AddressPool, in.DeviceGroupID = pool, group
	p, err := w.profiles.CreateWireGuardProfile(w.admin, in)
	if err != nil {
		w.t.Fatal(err)
	}
	return p.ID
}

// report sends a check-in of dev whose health carries the keys, through DeviceReports.RecordStatus.
func (w *peersWorld) report(dev uuid.UUID, keys ...protocol.WireGuardKey) {
	w.t.Helper()
	if err := w.reportErr(dev, keys...); err != nil {
		w.t.Fatal(err)
	}
}

func (w *peersWorld) reportErr(dev uuid.UUID, keys ...protocol.WireGuardKey) error {
	health, err := json.Marshal(map[string]any{"network": protocol.NetworkHealth{WireGuard: keys}})
	if err != nil {
		return err
	}
	return w.reports.RecordStatus(systemCtx(w.org), ingest.Heartbeat{DeviceID: dev, OrganizationID: w.org, ReceivedAt: time.Now().UTC(),
		AgentVersion: "0.1.0-alpha.13", Health: health})
}

func wg(profile uuid.UUID, key string, epoch int64) protocol.WireGuardKey {
	return protocol.WireGuardKey{ProfileID: profile.String(), PublicKey: key, KeyEpoch: epoch}
}

type peerRow struct {
	address   string
	key       *string
	epoch     int64
	retired   []string
	clearedAt *time.Time
}

func (w *peersWorld) row(profile, dev uuid.UUID) (peerRow, bool) {
	w.t.Helper()
	var r peerRow
	err := w.super.QueryRow(context.Background(), `SELECT host(address), public_key, key_epoch, retired_public_keys, lock_cleared_at
		FROM network_wireguard_peer WHERE profile_id = $1 AND device_id = $2`, profile, dev).Scan(&r.address, &r.key, &r.epoch, &r.retired, &r.clearedAt)
	if db.IsNoRows(err) {
		return r, false
	} else if err != nil {
		w.t.Fatal(err)
	}
	return r, true
}

func (w *peersWorld) events(code string) int {
	return w.count("SELECT count(*) FROM action WHERE organization_id = $1 AND code = $2 AND status = 'finished'", w.org, code)
}

func (w *peersWorld) lastParams(code string) map[string]any {
	w.t.Helper()
	var params map[string]any
	if err := w.super.QueryRow(context.Background(), `SELECT params FROM action WHERE organization_id = $1 AND code = $2
		ORDER BY started_at DESC, id DESC LIMIT 1`, w.org, code).Scan(&params); err != nil {
		w.t.Fatal(err)
	}
	return params
}

// export fetches the list for the gateway as an org_auditor and returns its keys.
func (w *peersWorld) export(profile uuid.UUID) (app.PeersExport, []string) {
	w.t.Helper()
	e, err := w.peers.Export(stepped(w.org, principal.RoleOrgAuditor), profile, "")
	if err != nil {
		w.t.Fatal(err)
	}
	var keys []string
	for _, line := range strings.Split(string(e.Body), "\n") {
		if k, ok := strings.CutPrefix(line, "PublicKey = "); ok {
			keys = append(keys, k)
		}
	}
	return e, keys
}

func (w *peersWorld) exported(profile uuid.UUID) []string {
	w.t.Helper()
	_, keys := w.export(profile)
	return keys
}

func (w *peersWorld) status(profile, dev uuid.UUID) pgstore.ListWireGuardPeersRow {
	w.t.Helper()
	res, err := w.peers.ListPeers(stepped(w.org, principal.RoleOrgAuditor), profile, app.PeerQuery{Page: app.ListPage{Sort: "address", Limit: 100}})
	if err != nil {
		w.t.Fatal(err)
	}
	for _, r := range res.Items {
		if r.DeviceID == dev {
			return r
		}
	}
	w.t.Fatalf("device %s is not in the peer list", dev)
	return pgstore.ListWireGuardPeersRow{}
}

// bundleEntry is what the compiler's read query gives dev for profile: its key epoch and address, or false.
func (w *peersWorld) bundleEntry(profile, dev uuid.UUID) (int64, string, bool) {
	w.t.Helper()
	var epoch int64
	var address string
	found := false
	err := w.orgPool.InOrg(w.admin, func(ctx context.Context, q *pgstore.Queries) error {
		rows, err := q.ListWireGuardProfilesForDevice(ctx, []uuid.UUID{dev})
		for _, r := range rows {
			if r.ProfileID == profile {
				epoch, address, found = r.KeyEpoch, r.Address, true
			}
		}
		return err
	})
	if err != nil {
		w.t.Fatal(err)
	}
	return epoch, address, found
}

func (w *peersWorld) revocation(dev uuid.UUID, action, status string) uuid.UUID {
	w.t.Helper()
	id := uuid.Must(uuid.NewV7())
	if action == "self_lock" {
		w.exec(`INSERT INTO revocation_request (id, organization_id, device_id, action, status, requested_at, period_days, reason)
			VALUES ($1, $2, $3, 'self_lock', $4, clock_timestamp(), 7, 'wireguard peers test')`, id, w.org, dev, status)
		return id
	}
	w.exec(`INSERT INTO revocation_request (id, organization_id, device_id, action, status, requested_by, requested_at, reason)
		VALUES ($1, $2, $3, $4, $5, $6, clock_timestamp(), 'wireguard peers test')`, id, w.org, dev, action, status, uuid.New())
	return id
}

func wantPeerProblem(t *testing.T, what string, err error, code string, status int) {
	t.Helper()
	var p *problem.Error
	if !errors.As(err, &p) || p.Code != code || p.Status != status {
		t.Fatalf("%s: %v, want %s (%d)", what, err, code, status)
	}
}

// TestWireGuardPeerAddresses is decision 50 rule 3 with a /28 pool (the smallest decision 27 allows): the first two devices get .2 and .3 (the first
// host address is the gateway's), each records network_profile.peer_added once, the same key again writes nothing,
// and two concurrent first keys get two different addresses.
func TestWireGuardPeerAddresses(t *testing.T) {
	w := newPeersWorld(t)
	profile := w.profile("10.9.0.0/28", nil)
	a, b := w.device("a"), w.device("b")
	w.report(a, wg(profile, peerKey(1), 1))
	w.report(b, wg(profile, peerKey(2), 1))
	ra, _ := w.row(profile, a)
	rb, _ := w.row(profile, b)
	if ra.address != "10.9.0.2" || rb.address != "10.9.0.3" {
		t.Fatalf("addresses %s %s, want 10.9.0.2 10.9.0.3", ra.address, rb.address)
	}
	if n := w.events("network_profile.peer_added"); n != 2 {
		t.Fatalf("%d peer_added, want 2", n)
	}
	p := w.lastParams("network_profile.peer_added")
	if p["address"] != "10.9.0.3" || len(p["key_fingerprint"].(string)) != 8 {
		t.Fatalf("params %v", p)
	}
	actions := w.count("SELECT count(*) FROM action WHERE organization_id = $1", w.org)
	outbox := w.count("SELECT count(*) FROM outbox WHERE organization_id = $1", w.org)
	w.report(a, wg(profile, peerKey(1), 1))
	if w.count("SELECT count(*) FROM action WHERE organization_id = $1", w.org) != actions ||
		w.count("SELECT count(*) FROM outbox WHERE organization_id = $1", w.org) != outbox {
		t.Fatal("the same key again wrote an event or a state change")
	}
	if _, address, ok := w.bundleEntry(profile, a); !ok || address != "10.9.0.2/28" {
		t.Fatalf("bundle address %q", address)
	}

	c, d := w.device("c"), w.device("d")
	var wgs sync.WaitGroup
	errs := make(chan error, 2)
	for i, dev := range []uuid.UUID{c, d} {
		wgs.Add(1)
		go func() {
			defer wgs.Done()
			errs <- w.reportErr(dev, wg(profile, peerKey(byte(10+i)), 1))
		}()
	}
	wgs.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	rc, _ := w.row(profile, c)
	rd, _ := w.row(profile, d)
	got := []string{rc.address, rd.address}
	slices.Sort(got)
	if !slices.Equal(got, []string{"10.9.0.4", "10.9.0.5"}) {
		t.Fatalf("concurrent first keys got %v", got)
	}
	for i := 6; i <= 14; i++ {
		filler := w.device("fill")
		w.exec(`INSERT INTO network_wireguard_peer (profile_id, device_id, organization_id, address, public_key)
			VALUES ($1, $2, $3, $4, $5)`, profile, filler, w.org, "10.9.0."+strconv.Itoa(i), peerKey(byte(100+i)))
	}
	f := w.device("f")
	w.report(f, wg(profile, peerKey(21), 1))
	if _, ok := w.row(profile, f); ok {
		t.Fatal("a device got an address of a full pool (.15 is the broadcast address)")
	}
	if n := w.events("network_profile.peer_added"); n != 4 {
		t.Fatalf("%d peer_added, want 4", n)
	}
}

// TestWireGuardKeyRules is decision 50 rules 1, 2 and 4 to 7: rejections are recorded once per distinct key, a key of
// another device is key_in_use, a device outside the audience or with a revoked row is ignored, a different key at the
// unchanged epoch is stored as unrequested, and an invalid key or a first key of epoch 2 changes nothing.
func TestWireGuardKeyRules(t *testing.T) {
	w := newPeersWorld(t)
	group := uuid.Must(uuid.NewV7())
	w.exec("INSERT INTO device_group (id, organization_id, name) VALUES ($1, $2, 'vpn-users')", group, w.org)
	profile := w.profile("10.20.0.0/24", &group)
	a, b, outside := w.device("a"), w.device("b"), w.device("out")
	for _, dev := range []uuid.UUID{a, b} {
		w.exec("INSERT INTO device_group_member (organization_id, device_group_id, device_id) VALUES ($1, $2, $3)", w.org, group, dev)
	}
	w.report(outside, wg(profile, peerKey(9), 1))
	w.report(a, wg(profile, "not-a-key", 1), wg(profile, peerKey(1), 2))
	if _, ok := w.row(profile, outside); ok {
		t.Fatal("a device outside the audience got a row")
	}
	if _, ok := w.row(profile, a); ok {
		t.Fatal("an invalid key or a first key of epoch 2 was stored")
	}
	w.report(a, wg(profile, peerKey(1), 1))
	w.report(b, wg(profile, peerKey(2), 1))

	w.report(a, wg(profile, peerKey(3), 2))
	w.report(a, wg(profile, peerKey(3), 2))
	if n := w.events("device.wireguard_key_rejected"); n != 1 || w.lastParams("device.wireguard_key_rejected")["reason"] != "wrong_epoch" {
		t.Fatalf("%d rejections, want one wrong_epoch", n)
	}
	w.report(b, wg(profile, peerKey(1), 1))
	if n := w.events("device.wireguard_key_rejected"); n != 2 || w.lastParams("device.wireguard_key_rejected")["reason"] != "key_in_use" {
		t.Fatalf("%d rejections, want key_in_use", n)
	}
	if r, _ := w.row(profile, b); *r.key != peerKey(2) {
		t.Fatal("device B took device A's key")
	}

	w.report(a, wg(profile, peerKey(4), 1))
	r, _ := w.row(profile, a)
	if *r.key != peerKey(4) || !slices.Contains(r.retired, peerKey(1)) || w.lastParams("device.wireguard_key_changed")["cause"] != "unrequested" {
		t.Fatalf("lost key: row %+v, params %v", r, w.lastParams("device.wireguard_key_changed"))
	}

	if _, err := w.peers.RotatePeerKey(w.admin, profile, a, true); err != nil {
		t.Fatal(err)
	}
	rejections := w.events("device.wireguard_key_rejected")
	w.report(b, wg(profile, peerKey(4), 1))
	if w.events("device.wireguard_key_rejected") != rejections+1 || w.lastParams("device.wireguard_key_rejected")["reason"] != "key_in_use" {
		t.Fatal("device B registered device A's retired key")
	}
	if r, _ := w.row(profile, b); *r.key != peerKey(2) {
		t.Fatal("device B took device A's retired key")
	}

	if _, err := w.peers.RevokePeer(w.admin, profile, b, "laptop stolen"); err != nil {
		t.Fatal(err)
	}
	before := w.count("SELECT count(*) FROM action WHERE organization_id = $1", w.org)
	w.report(b, wg(profile, peerKey(5), 1), wg(profile, peerKey(5), 2))
	if w.count("SELECT count(*) FROM action WHERE organization_id = $1", w.org) != before {
		t.Fatal("a revoked row recorded an event")
	}
	for _, code := range []string{"device.wireguard_key_rejected", "device.wireguard_key_changed", "network_profile.peer_added"} {
		raw := w.count("SELECT count(*) FROM action WHERE organization_id = $1 AND code = $2 AND params::text LIKE '%' || $3 || '%'",
			w.org, code, peerKey(1)[:20])
		if raw != 0 {
			t.Fatalf("%s holds key material beyond a fingerprint", code)
		}
	}
}

// TestWireGuardRotation is decision 54 rotate-key and rotate-keys: without immediate the export keeps the old key
// until the new one of the new epoch arrives (cause rotation); the old key reported later is retired_key. With
// immediate, and after reinstate, the old key leaves the export in the same transaction and the bundle entry carries
// the new epoch with address "" until the new key arrived.
func TestWireGuardRotation(t *testing.T) {
	w := newPeersWorld(t)
	profile := w.profile("10.30.0.0/24", nil)
	a, b := w.device("a"), w.device("b")
	w.report(a, wg(profile, peerKey(1), 1))
	w.report(b, wg(profile, peerKey(2), 1))

	if _, err := w.peers.RotatePeerKey(w.admin, profile, a, false); err != nil {
		t.Fatal(err)
	}
	if keys := w.exported(profile); !slices.Contains(keys, peerKey(1)) {
		t.Fatalf("export %v lost the old key before the new one arrived", keys)
	}
	if epoch, address, _ := w.bundleEntry(profile, a); epoch != 2 || address == "" {
		t.Fatalf("bundle epoch %d address %q", epoch, address)
	}
	w.report(a, wg(profile, peerKey(3), 2))
	if keys := w.exported(profile); slices.Contains(keys, peerKey(1)) || !slices.Contains(keys, peerKey(3)) {
		t.Fatalf("export %v after the new key", keys)
	}
	if p := w.lastParams("device.wireguard_key_changed"); p["cause"] != "rotation" {
		t.Fatalf("params %v", p)
	}
	w.report(a, wg(profile, peerKey(1), 2))
	if p := w.lastParams("device.wireguard_key_rejected"); p["reason"] != "retired_key" {
		t.Fatalf("old key replayed: %v", p)
	}

	if _, err := w.peers.RotatePeerKey(w.admin, profile, a, true); err != nil {
		t.Fatal(err)
	}
	if keys := w.exported(profile); slices.Contains(keys, peerKey(3)) {
		t.Fatal("an immediate rotation left the old key in the export")
	}
	if epoch, address, ok := w.bundleEntry(profile, a); !ok || epoch != 3 || address != "" {
		t.Fatalf("bundle after immediate: epoch %d address %q", epoch, address)
	}
	if p := w.lastParams("network_profile.key_rotation_requested"); p["scope"] != "peer" || p["immediate"] != true {
		t.Fatalf("params %v", p)
	}
	w.report(a, wg(profile, peerKey(4), 3))
	if !slices.Contains(w.exported(profile), peerKey(4)) {
		t.Fatal("the new key of the immediate rotation is not exported")
	}

	n, err := w.peers.RotateProfileKeys(w.admin, profile)
	if err != nil || n != 2 {
		t.Fatalf("rotate-keys %d, %v", n, err)
	}
	if p := w.lastParams("network_profile.key_rotation_requested"); p["scope"] != "profile" || p["peers"] != float64(2) {
		t.Fatalf("params %v", p)
	}
	if rb, _ := w.row(profile, b); rb.epoch != 2 || *rb.key != peerKey(2) {
		t.Fatalf("rotate-keys row %+v", rb)
	}

	if _, err := w.peers.RevokePeer(w.admin, profile, b, "replaced"); err != nil {
		t.Fatal(err)
	}
	_, err = w.peers.RotatePeerKey(w.admin, profile, b, false)
	wantPeerProblem(t, "rotate a revoked peer", err, "invalid_state", http.StatusConflict)
	_, err = w.peers.RevokePeer(w.admin, profile, b, "again")
	wantPeerProblem(t, "revoke a revoked peer", err, "invalid_state", http.StatusConflict)
	_, err = w.peers.ReinstatePeer(w.admin, profile, a)
	wantPeerProblem(t, "reinstate an active peer", err, "invalid_state", http.StatusConflict)
	if _, err := w.peers.ReinstatePeer(w.admin, profile, b); err != nil {
		t.Fatal(err)
	}
	if epoch, address, ok := w.bundleEntry(profile, b); !ok || epoch != 3 || address != "" {
		t.Fatalf("bundle after reinstate: epoch %d address %q %v", epoch, address, ok)
	}
	if p := w.lastParams("network_profile.peer_reinstated"); p["after"] != "revocation" {
		t.Fatalf("params %v", p)
	}
	_, err = w.peers.RevokePeer(w.admin, profile, b, "")
	wantPeerProblem(t, "empty reason", err, "invalid_request", http.StatusUnprocessableEntity)
	_, err = w.peers.RevokePeer(w.admin, profile, uuid.New(), "x")
	wantPeerProblem(t, "no row", err, "not_found", http.StatusNotFound)
}

// TestWireGuardExportEndsPeers is decision 56: retire, a recorded uninstall, quarantine, leaving the profile's group and
// revoke each take a device out of the export without any WireGuard call, and the peer list names why.
func TestWireGuardExportEndsPeers(t *testing.T) {
	w := newPeersWorld(t)
	group := uuid.Must(uuid.NewV7())
	w.exec("INSERT INTO device_group (id, organization_id, name) VALUES ($1, $2, 'vpn')", group, w.org)
	profile := w.profile("10.40.0.0/24", &group)
	for i, c := range []struct {
		name   string
		end    func(dev uuid.UUID)
		status string
	}{
		{"retire", func(d uuid.UUID) { w.exec("UPDATE device SET state = 'retired' WHERE id = $1", d) }, "device_inactive"},
		{"uninstall", func(d uuid.UUID) { w.exec("UPDATE device SET uninstalled_at = now() WHERE id = $1", d) }, "device_inactive"},
		{"quarantine", func(d uuid.UUID) { w.exec("UPDATE device SET state = 'quarantined' WHERE id = $1", d) }, "device_inactive"},
		{"leave group", func(d uuid.UUID) { w.exec("DELETE FROM device_group_member WHERE device_id = $1", d) }, "outside_audience"},
		{"revoke", func(d uuid.UUID) {
			if _, err := w.peers.RevokePeer(w.admin, profile, d, "gone"); err != nil {
				t.Fatal(err)
			}
		}, "revoked"},
	} {
		dev := w.device("d")
		w.exec("INSERT INTO device_group_member (organization_id, device_group_id, device_id) VALUES ($1, $2, $3)", w.org, group, dev)
		key := peerKey(byte(i + 1))
		w.report(dev, wg(profile, key, 1))
		if !slices.Contains(w.exported(profile), key) || w.status(profile, dev).Status != "active" {
			t.Fatalf("%s: not exported before", c.name)
		}
		c.end(dev)
		if slices.Contains(w.exported(profile), key) {
			t.Fatalf("%s: still exported", c.name)
		}
		if got := w.status(profile, dev).Status; got != c.status {
			t.Fatalf("%s: status %s, want %s", c.name, got, c.status)
		}
	}
	if n := w.events("network_profile.peer_revoked"); n != 1 {
		t.Fatalf("%d peer_revoked", n)
	}
}

// TestWireGuardLockBlocks is decision 58 row by row: a Lock or Destroy in any status but cancelled takes the device out
// of the export and of its bundle's WireGuard entries at once (no approval, issuance or delivery, no recompile); a
// cancelled one leaves it in with its key; self_lock never matters. The peer list shows lock_requested with the
// blocking request, and a key the blocked device reports is ignored without an event.
func TestWireGuardLockBlocks(t *testing.T) {
	w := newPeersWorld(t)
	profile := w.profile("10.50.0.0/24", nil)
	statuses := []string{"requested", "approved", "issued", "delivered", "confirmed", "failed", "rejected", "expired", "cancelled"}
	for _, action := range []string{"lock", "destroy", "self_lock"} {
		for i, status := range statuses {
			dev := w.device(action)
			key := peerKey(byte(i + 1 + 16*len(action)))
			w.report(dev, wg(profile, key, 1))
			req := w.revocation(dev, action, status)
			blocked := action != "self_lock" && status != "cancelled"
			_, address, inBundle := w.bundleEntry(profile, dev)
			if exported := slices.Contains(w.exported(profile), key); exported == blocked || inBundle == blocked {
				t.Fatalf("%s %s: exported %v, in bundle %v, want blocked %v", action, status, exported, inBundle, blocked)
			}
			v := w.status(profile, dev)
			if blocked && (v.Status != "lock_requested" || v.BlockingRevocationID.UUID != req) {
				t.Fatalf("%s %s: status %s blocking %v", action, status, v.Status, v.BlockingRevocationID)
			}
			if !blocked && (v.Status != "active" || *v.PublicKey != key || address == "") {
				t.Fatalf("%s %s: status %s", action, status, v.Status)
			}
			if blocked {
				before := w.count("SELECT count(*) FROM action WHERE organization_id = $1", w.org)
				w.report(dev, wg(profile, peerKey(200), 1), wg(profile, key, 2))
				if w.count("SELECT count(*) FROM action WHERE organization_id = $1", w.org) != before {
					t.Fatalf("%s %s: a blocked device's key recorded an event", action, status)
				}
			}
		}
	}
}

// TestWireGuardReinstateAfterLock is decision 54 reinstate with decision 58: refused while a Lock or Destroy is under
// way and after a confirmed Destroy; after a finished Lock it sets lock_cleared_at, raises the epoch, retires the key
// and records after: lock; a later Lock blocks again.
func TestWireGuardReinstateAfterLock(t *testing.T) {
	w := newPeersWorld(t)
	profile := w.profile("10.60.0.0/24", nil)
	for _, open := range []string{"requested", "approved", "issued", "delivered"} {
		for _, action := range []string{"lock", "destroy"} {
			dev := w.device("open")
			w.report(dev, wg(profile, peerKey(1+byte(len(open)+len(action))), 1))
			w.revocation(dev, action, open)
			_, err := w.peers.ReinstatePeer(w.admin, profile, dev)
			wantPeerProblem(t, action+" "+open, err, "invalid_state", http.StatusConflict)
		}
	}
	destroyed := w.device("destroyed")
	w.report(destroyed, wg(profile, peerKey(40), 1))
	w.revocation(destroyed, "destroy", "confirmed")
	_, err := w.peers.ReinstatePeer(w.admin, profile, destroyed)
	wantPeerProblem(t, "confirmed destroy", err, "invalid_state", http.StatusConflict)

	both := w.device("both")
	w.report(both, wg(profile, peerKey(45), 1))
	if _, err := w.peers.RevokePeer(w.admin, profile, both, "stolen"); err != nil {
		t.Fatal(err)
	}
	lifted := w.revocation(both, "lock", "confirmed")
	if _, err := w.peers.ReinstatePeer(w.admin, profile, both); err != nil {
		t.Fatal(err)
	}
	if p := w.lastParams("network_profile.peer_reinstated"); p["after"] != "revocation" || p["blocking_revocation_id"] != lifted.String() {
		t.Fatalf("revoked and blocked: params %v", p)
	}

	for i, done := range []string{"confirmed", "rejected", "failed", "expired"} {
		dev := w.device("locked")
		key := peerKey(byte(50 + i))
		w.report(dev, wg(profile, key, 1))
		w.revocation(dev, "lock", done)
		v, err := w.peers.ReinstatePeer(w.admin, profile, dev)
		if err != nil || v.Status != "awaiting_key" {
			t.Fatalf("reinstate after %s lock: %+v, %v", done, v, err)
		}
		r, _ := w.row(profile, dev)
		if r.clearedAt == nil || r.epoch != 2 || r.key != nil || !slices.Contains(r.retired, key) {
			t.Fatalf("after %s: row %+v", done, r)
		}
		if p := w.lastParams("network_profile.peer_reinstated"); p["after"] != "lock" {
			t.Fatalf("params %v", p)
		}
		w.report(dev, wg(profile, key, 2))
		if p := w.lastParams("device.wireguard_key_rejected"); p["reason"] != "retired_key" {
			t.Fatalf("old key after reinstate: %v", p)
		}
		next := peerKey(byte(60 + i))
		w.report(dev, wg(profile, next, 2))
		if !slices.Contains(w.exported(profile), next) {
			t.Fatalf("after %s: the new key is not exported", done)
		}
		w.revocation(dev, "lock", "requested")
		if slices.Contains(w.exported(profile), next) {
			t.Fatalf("after %s: a second Lock did not block", done)
		}
	}
}

// TestWireGuardExportETag is decisions 51 and 53: a 200 records peers_exported and sets exported_etag; If-None-Match
// with the ETag is a 304 without an event and without a write; gateway_current follows the list.
func TestWireGuardExportETag(t *testing.T) {
	w := newPeersWorld(t)
	profile := w.profile("10.70.0.0/24", nil)
	dev := w.device("a")
	w.report(dev, wg(profile, peerKey(1), 1))
	auditor := stepped(w.org, principal.RoleOrgAuditor)
	detail := func() app.WireGuardDetail {
		d, err := w.peers.GetWireGuardDetail(auditor, profile)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	if d := detail(); d.GatewayCurrent() || d.Profile.ExportedEtag != nil || len(d.PeersETag) != 64 {
		t.Fatalf("before the first export: %+v", d)
	}
	e, _ := w.export(profile)
	d := detail()
	if !d.GatewayCurrent() || *d.Profile.ExportedEtag != e.ETag || d.Profile.ExportedAt == nil {
		t.Fatalf("after the export: %+v", d)
	}
	if p := w.lastParams("network_profile.peers_exported"); p["etag"] != e.ETag[:12] || p["peers"] != float64(1) {
		t.Fatalf("params %v", p)
	}
	events, at := w.events("network_profile.peers_exported"), d.Profile.ExportedAt
	again, err := w.peers.Export(auditor, profile, `"`+e.ETag+`"`)
	if err != nil || !again.NotModified || len(again.Body) != 0 {
		t.Fatalf("If-None-Match: %+v, %v", again, err)
	}
	if w.events("network_profile.peers_exported") != events || !detail().Profile.ExportedAt.Equal(*at) {
		t.Fatal("a 304 recorded an event or wrote exported_at")
	}
	if _, err := w.peers.RevokePeer(w.admin, profile, dev, "lost"); err != nil {
		t.Fatal(err)
	}
	if detail().GatewayCurrent() {
		t.Fatal("gateway_current after a revoke")
	}
	w.export(profile)
	if !detail().GatewayCurrent() {
		t.Fatal("gateway_current after the next export")
	}
}

// TestWireGuardPeerAccess: an org_auditor reads the list and the export and is forbidden every action; an
// administrator without a step-up is refused; another organization finds nothing, and a device of another
// organization that reports this organization's profile writes nothing.
func TestWireGuardPeerAccess(t *testing.T) {
	w := newPeersWorld(t)
	profile := w.profile("10.80.0.0/24", nil)
	dev := w.device("a")
	w.report(dev, wg(profile, peerKey(1), 1))
	auditor := stepped(w.org, principal.RoleOrgAuditor)
	if _, err := w.peers.ListPeers(auditor, profile, app.PeerQuery{Page: app.ListPage{Sort: "address", Limit: 10}}); err != nil {
		t.Fatal(err)
	}
	for name, call := range map[string]func(ctx context.Context) error{
		"revoke":      func(ctx context.Context) error { _, err := w.peers.RevokePeer(ctx, profile, dev, "x"); return err },
		"reinstate":   func(ctx context.Context) error { _, err := w.peers.ReinstatePeer(ctx, profile, dev); return err },
		"rotate-key":  func(ctx context.Context) error { _, err := w.peers.RotatePeerKey(ctx, profile, dev, false); return err },
		"rotate-keys": func(ctx context.Context) error { _, err := w.peers.RotateProfileKeys(ctx, profile); return err },
	} {
		wantPeerProblem(t, name+" as auditor", call(auditor), "forbidden", http.StatusForbidden)
		wantPeerProblem(t, name+" without step-up", call(w.admin0()), "step_up_required", http.StatusForbidden)
	}

	other := newHarness(t)
	otherAdmin := stepped(other.org, principal.RoleOrgAdmin)
	otherPeers := app.NewNetworkPeers(other.runner, other.orgPool)
	_, err := otherPeers.Export(otherAdmin, profile, "")
	wantPeerProblem(t, "export of another organization", err, "not_found", http.StatusNotFound)
	_, err = otherPeers.ListPeers(otherAdmin, profile, app.PeerQuery{Page: app.ListPage{Sort: "address", Limit: 10}})
	wantPeerProblem(t, "list of another organization", err, "not_found", http.StatusNotFound)
	_, err = otherPeers.RevokePeer(otherAdmin, profile, dev, "x")
	wantPeerProblem(t, "revoke in another organization", err, "not_found", http.StatusNotFound)

	foreign := uuid.Must(uuid.NewV7())
	w.exec("INSERT INTO device (id, organization_id, hostname, state) VALUES ($1, $2, 'foreign', 'active')", foreign, other.org)
	health, _ := json.Marshal(map[string]any{"network": protocol.NetworkHealth{WireGuard: []protocol.WireGuardKey{wg(profile, peerKey(9), 1)}}})
	if err := w.reports.RecordStatus(systemCtx(other.org), ingest.Heartbeat{DeviceID: foreign, OrganizationID: other.org,
		ReceivedAt: time.Now().UTC(), Health: health}); err != nil {
		t.Fatal(err)
	}
	if n := w.count("SELECT count(*) FROM network_wireguard_peer WHERE device_id = $1 OR organization_id = $2", foreign, other.org); n != 0 {
		t.Fatalf("a device of another organization wrote %d peer rows", n)
	}
}

// admin0 is an organization administrator without a step-up.
func (w *peersWorld) admin0() context.Context { return w.harness.admin(principal.RoleOrgAdmin) }

// TestWireGuardQuarantineRelease is decision 55 (b): releasing a device from quarantine raises the epoch of its rows,
// clears the key and retires it; a revoked row is left alone.
func TestWireGuardQuarantineRelease(t *testing.T) {
	w := newPeersWorld(t)
	profile, revoked := w.profile("10.90.0.0/24", nil), w.profile("10.91.0.0/24", nil)
	dev := w.device("q")
	w.report(dev, wg(profile, peerKey(1), 1), wg(revoked, peerKey(2), 1))
	if _, err := w.peers.RevokePeer(w.admin, revoked, dev, "test"); err != nil {
		t.Fatal(err)
	}
	w.exec("UPDATE device SET state = 'quarantined' WHERE id = $1", dev)
	if _, err := w.devices.ReleaseQuarantine(stepped(w.org, principal.RoleOrgAdmin), dev); err != nil {
		t.Fatal(err)
	}
	r, _ := w.row(profile, dev)
	if r.epoch != 2 || r.key != nil || !slices.Contains(r.retired, peerKey(1)) {
		t.Fatalf("after release: %+v", r)
	}
	if rr, _ := w.row(revoked, dev); rr.epoch != 1 {
		t.Fatalf("the revoked row was rotated: %+v", rr)
	}
}

// TestWireGuardHandOver is decision 55 (a): a hand-over with rotate_vpn_keys renews the device's keys and records
// rotated_vpn_keys; without it the rows stay unchanged.
func TestWireGuardHandOver(t *testing.T) {
	for _, rotate := range []bool{true, false} {
		w := newHandoverWorld(t)
		profiles := app.NewNetworkProfiles(w.runner, w.pool)
		in := wireGuardInput("handover-vpn")
		p, err := profiles.CreateWireGuardProfile(stepped(w.org, principal.RoleOrgAdmin), in)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.super.Exec(context.Background(), `INSERT INTO network_wireguard_peer (profile_id, device_id, organization_id, address, public_key)
			VALUES ($1, $2, $3, '10.20.0.2', $4)`, p.ID, w.device, w.org, peerKey(1)); err != nil {
			t.Fatal(err)
		}
		ctx := principal.With(context.Background(), w.account(t, principal.RoleOrgOperator, false))
		next := w.user(t, w.org, "next")
		input := w.input(next)
		input.RotateVPNKeys = rotate
		rec, err := w.handovers.HandOver(ctx, w.device, input)
		if err != nil {
			t.Fatal(err)
		}
		var epoch int64
		var key *string
		if err := w.super.QueryRow(context.Background(), "SELECT key_epoch, public_key FROM network_wireguard_peer WHERE device_id = $1",
			w.device).Scan(&epoch, &key); err != nil {
			t.Fatal(err)
		}
		if rec.RotatedVpnKeys != rotate || (rotate && (epoch != 2 || key != nil)) || (!rotate && (epoch != 1 || key == nil)) {
			t.Fatalf("rotate %v: record %v, epoch %d, key %v", rotate, rec.RotatedVpnKeys, epoch, key)
		}
		var param bool
		if err := w.super.QueryRow(context.Background(), `SELECT (params->>'rotated_vpn_keys')::bool FROM action
			WHERE organization_id = $1 AND code = 'device.handed_over'`, w.org).Scan(&param); err != nil || param != rotate {
			t.Fatalf("audit param %v, %v", param, err)
		}
	}
}

// waitForLockWait waits until a backend of the test database waits for a row lock.
func (w *peersWorld) waitForLockWait() {
	w.t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for w.count("SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND datname = current_database()") == 0 {
		if time.Now().After(deadline) {
			w.t.Fatal("no backend waits for the lock")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// heldTx opens a transaction of the superuser on a connection of its own, for a concurrent writer that holds locks.
func (w *peersWorld) heldTx() pgx.Tx {
	w.t.Helper()
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, pgtest.SharedPaddock(w.t).Super)
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(func() { _ = conn.Close(ctx) })
	tx, err := conn.Begin(ctx)
	if err != nil {
		w.t.Fatal(err)
	}
	return tx
}

// TestWireGuardReinstateRace (fix round 1): a Lock recorded concurrently with a reinstate, holding the device lock the
// way Revocations.Request does and with a requested_at before the reinstate started, is seen by the reinstate, which
// waits for the device lock and refuses with invalid_state instead of clearing the new Lock.
func TestWireGuardReinstateRace(t *testing.T) {
	w := newPeersWorld(t)
	profile := w.profile("10.61.0.0/24", nil)
	dev := w.device("race")
	w.report(dev, wg(profile, peerKey(1), 1))
	if _, err := w.peers.RevokePeer(w.admin, profile, dev, "lost"); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	tx := w.heldTx()
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, "SELECT 1 FROM device WHERE id = $1 FOR UPDATE", dev); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO revocation_request (id, organization_id, device_id, action, status, requested_by, requested_at, reason)
		VALUES ($1, $2, $3, 'lock', 'requested', $4, now(), 'race')`, uuid.Must(uuid.NewV7()), w.org, dev, uuid.New()); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := w.peers.ReinstatePeer(w.admin, profile, dev)
		done <- err
	}()
	w.waitForLockWait()
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	wantPeerProblem(t, "reinstate during a Lock request", <-done, "invalid_state", http.StatusConflict)
	if v := w.status(profile, dev); v.Status != "revoked" || !v.BlockingRevocationID.Valid {
		t.Fatalf("after the race: %+v", v)
	}
}

// TestWireGuardKeyOnRevokedRow (fix round 1): a check-in that waits for the row while a revoke holds it reads rule 1
// again once it has the row: its new key is neither stored on the revoked row nor recorded.
func TestWireGuardKeyOnRevokedRow(t *testing.T) {
	w := newPeersWorld(t)
	profile := w.profile("10.62.0.0/24", nil)
	dev := w.device("revoked")
	w.report(dev, wg(profile, peerKey(1), 1))
	ctx := context.Background()
	tx := w.heldTx()
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `UPDATE network_wireguard_peer SET admin_revoked_at = now(), admin_revoked_reason = 'race',
		retired_public_keys = retired_public_keys || public_key, public_key = NULL WHERE profile_id = $1 AND device_id = $2`, profile, dev); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- w.reportErr(dev, wg(profile, peerKey(2), 1)) }()
	w.waitForLockWait()
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if r, _ := w.row(profile, dev); r.key != nil {
		t.Fatalf("a key was stored on a revoked row: %v", *r.key)
	}
	if n := w.events("device.wireguard_key_changed") + w.events("device.wireguard_key_rejected"); n != 0 {
		t.Fatalf("%d key events for a revoked row", n)
	}
}
