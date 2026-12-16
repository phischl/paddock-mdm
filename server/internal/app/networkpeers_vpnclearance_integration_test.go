package app_test

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
	"github.com/phischl/paddock-mdm/server/internal/platform/httpx"
	"github.com/phischl/paddock-mdm/server/internal/principal"
	"github.com/phischl/paddock-mdm/server/internal/testsupport/pgtest"
)

// deviceBlock is the device detail's vpn_blocking_revocation_id (decision 98 point 8), read as an org_auditor.
func (w *peersWorld) deviceBlock(dev uuid.UUID) uuid.NullUUID {
	w.t.Helper()
	d, err := w.devices.Get(stepped(w.org, principal.RoleOrgAuditor), dev)
	if err != nil {
		w.t.Fatal(err)
	}
	return d.VPNBlockingRevocationID
}

// cleared is the device's stored clearance array, nil without a row.
func (w *peersWorld) cleared(dev uuid.UUID) []uuid.UUID {
	w.t.Helper()
	var ids []uuid.UUID
	err := w.super.QueryRow(context.Background(), "SELECT cleared_request_ids FROM device_vpn_clearance WHERE device_id = $1", dev).Scan(&ids)
	if db.IsNoRows(err) {
		return nil
	} else if err != nil {
		w.t.Fatal(err)
	}
	return ids
}

func (w *peersWorld) hostname(dev uuid.UUID) string {
	w.t.Helper()
	var h string
	if err := w.super.QueryRow(context.Background(), "SELECT hostname FROM device WHERE id = $1", dev).Scan(&h); err != nil {
		w.t.Fatal(err)
	}
	return h
}

func (w *peersWorld) reinstateDevice(dev uuid.UUID) app.DeviceVPNReinstated {
	w.t.Helper()
	r, err := w.peers.ReinstateDevice(w.admin, dev)
	if err != nil {
		w.t.Fatalf("reinstate-vpn: %v", err)
	}
	return r
}

func wantDetail(t *testing.T, what string, err error, detail string) {
	t.Helper()
	wantPeerProblem(t, what, err, "invalid_state", http.StatusConflict)
	if !strings.Contains(err.Error(), detail) {
		t.Fatalf("%s: %v, want the detail %q", what, err, detail)
	}
}

// TestWireGuardReinstateDevice is decision 98 point 3: reinstate-vpn is refused while a Lock or Destroy is under way,
// after a confirmed Destroy and when nothing blocks; after a finished Lock it clears the request by its ID, renews the
// keys of every peer that is not revoked, and a Lock recorded later blocks again. Each clear stores every finished ID.
func TestWireGuardReinstateDevice(t *testing.T) {
	w := newPeersWorld(t)
	profile := w.profile("10.60.0.0/24", nil)
	for i, open := range []string{"requested", "approved", "issued", "delivered"} {
		for j, action := range []string{"lock", "destroy"} {
			dev := w.device("open")
			key := peerKey(byte(1 + 2*i + j))
			w.report(dev, wg(profile, key, 1))
			w.revocation(dev, action, open)
			_, err := w.peers.ReinstateDevice(w.admin, dev)
			wantDetail(t, action+" "+open, err, "under way")
			if w.cleared(dev) != nil || slices.Contains(w.exported(profile), key) {
				t.Fatalf("%s %s: a refused reinstate-vpn cleared the device", action, open)
			}
		}
	}

	destroyed := w.device("destroyed")
	w.report(destroyed, wg(profile, peerKey(20), 1))
	w.revocation(destroyed, "lock", "expired")
	w.revocation(destroyed, "destroy", "confirmed")
	_, err := w.peers.ReinstateDevice(w.admin, destroyed)
	wantDetail(t, "confirmed destroy", err, "new enrollment")
	if w.cleared(destroyed) != nil || slices.Contains(w.exported(profile), peerKey(20)) {
		t.Fatal("a confirmed Destroy was cleared")
	}

	free := w.device("free")
	w.report(free, wg(profile, peerKey(21), 1))
	_, err = w.peers.ReinstateDevice(w.admin, free)
	wantDetail(t, "nothing blocks", err, "no Lock or Destroy blocks the device")
	if _, err := w.peers.ReinstateDevice(w.admin, uuid.New()); !errors.Is(err, errNotFound(t, err)) {
		t.Fatalf("unknown device: %v", err)
	}

	for i, done := range []string{"confirmed", "rejected", "failed", "expired"} {
		dev := w.device("locked")
		key := peerKey(byte(50 + i))
		w.report(dev, wg(profile, key, 1))
		req := w.revocation(dev, "lock", done)
		if r := w.reinstateDevice(dev); r.Cleared != 1 || r.Peers != 1 {
			t.Fatalf("after %s: %+v", done, r)
		}
		if p := w.lastParams("device.vpn_reinstated"); p["cleared"] != float64(1) || p["peers"] != float64(1) {
			t.Fatalf("after %s: params %v", done, p)
		}
		if got := w.cleared(dev); !slices.Equal(got, []uuid.UUID{req}) {
			t.Fatalf("after %s: cleared %v", done, got)
		}
		r, _ := w.row(profile, dev)
		if r.epoch != 2 || r.key != nil || !slices.Contains(r.retired, key) {
			t.Fatalf("after %s: row %+v", done, r)
		}
		if w.deviceBlock(dev).Valid || w.status(profile, dev).Status != "awaiting_key" {
			t.Fatalf("after %s: still blocked", done)
		}
		_, err := w.peers.ReinstateDevice(w.admin, dev)
		wantDetail(t, "second reinstate-vpn", err, "no Lock or Destroy blocks the device")
		w.report(dev, wg(profile, key, 2))
		if p := w.lastParams("device.wireguard_key_rejected"); p["reason"] != "retired_key" {
			t.Fatalf("old key after reinstate-vpn: %v", p)
		}
		next := peerKey(byte(60 + i))
		w.report(dev, wg(profile, next, 2))
		if !slices.Contains(w.exported(profile), next) {
			t.Fatalf("after %s: the new key is not exported", done)
		}
		later := w.revocation(dev, "lock", "requested")
		if slices.Contains(w.exported(profile), next) || w.deviceBlock(dev).UUID != later {
			t.Fatalf("after %s: a later Lock did not block", done)
		}
	}

	dev := w.device("many")
	w.report(dev, wg(profile, peerKey(70), 1))
	first, second := w.revocation(dev, "lock", "expired"), w.revocation(dev, "destroy", "rejected")
	if r := w.reinstateDevice(dev); r.Cleared != 2 {
		t.Fatalf("two finished requests: %+v", r)
	}
	want := []uuid.UUID{first, second}
	slices.SortFunc(want, func(a, b uuid.UUID) int { return strings.Compare(a.String(), b.String()) })
	if got := w.cleared(dev); !slices.Equal(got, want) {
		t.Fatalf("cleared %v, want %v", got, want)
	}
	third := w.revocation(dev, "lock", "failed")
	if w.deviceBlock(dev).UUID != third {
		t.Fatal("a third finished request does not block")
	}
	if r := w.reinstateDevice(dev); r.Cleared != 1 {
		t.Fatalf("third request: %+v", r)
	}
	if got := w.cleared(dev); len(got) != 3 || !slices.Contains(got, third) {
		t.Fatalf("cleared %v, want three IDs", got)
	}
}

// errNotFound returns the not_found problem when err is one, so the caller's errors.Is reads as a check.
func errNotFound(t *testing.T, err error) error {
	t.Helper()
	wantPeerProblem(t, "unknown device", err, "not_found", http.StatusNotFound)
	return err
}

// TestWireGuardPeerReinstateLeavesLock is decision 98 point 5: the peer reinstate ends an administrator's revocation
// only; a revoked peer of a device with an expired Lock comes back as lock_requested, stays out of the list, and no
// clearance is written. A peer that is not revoked is invalid_state.
func TestWireGuardPeerReinstateLeavesLock(t *testing.T) {
	w := newPeersWorld(t)
	profile := w.profile("10.63.0.0/24", nil)
	dev := w.device("revoked")
	w.report(dev, wg(profile, peerKey(1), 1))
	if _, err := w.peers.RevokePeer(w.admin, profile, dev, "stolen"); err != nil {
		t.Fatal(err)
	}
	lock := w.revocation(dev, "lock", "expired")
	v, err := w.peers.ReinstatePeer(w.admin, profile, dev)
	if err != nil || v.Status != "lock_requested" || v.BlockingRevocationID.UUID != lock {
		t.Fatalf("reinstate: %+v, %v", v, err)
	}
	if p := w.lastParams("network_profile.peer_reinstated"); p["after"] != nil || p["blocking_revocation_id"] != nil {
		t.Fatalf("params %v", p)
	}
	w.report(dev, wg(profile, peerKey(2), 2))
	if slices.Contains(w.exported(profile), peerKey(2)) || w.clearances() != 0 {
		t.Fatal("the peer reinstate ended the Lock block")
	}
	_, err = w.peers.ReinstatePeer(w.admin, profile, dev)
	wantDetail(t, "reinstate an unrevoked peer", err, "not revoked")
}

// TestWireGuardClockSkew is decision 98 point 2 with requested_at from a clock that differs from the database's: a
// Lock recorded after a clear blocks although its requested_at is an hour before the database's now() and before the
// cleared request's; a confirmed Lock whose requested_at is an hour ahead is cleared all the same.
func TestWireGuardClockSkew(t *testing.T) {
	w := newPeersWorld(t)
	profile := w.profile("10.64.0.0/24", nil)
	var dbNow time.Time
	if err := w.super.QueryRow(context.Background(), "SELECT now()").Scan(&dbNow); err != nil {
		t.Fatal(err)
	}

	t.Run("API clock behind", func(t *testing.T) {
		dev := w.device("behind")
		w.report(dev, wg(profile, peerKey(1), 1))
		w.revocationAt(dev, "lock", "expired", dbNow)
		w.reinstateDevice(dev)
		w.report(dev, wg(profile, peerKey(2), 2))
		if !slices.Contains(w.exported(profile), peerKey(2)) {
			t.Fatal("not exported after the clear")
		}
		later := w.revocationAt(dev, "lock", "requested", dbNow.Add(-time.Hour))
		if slices.Contains(w.exported(profile), peerKey(2)) {
			t.Fatal("a Lock with an older requested_at did not block the export")
		}
		if _, _, ok := w.bundleEntry(profile, dev); ok {
			t.Fatal("a Lock with an older requested_at did not block the bundle")
		}
		if v := w.status(profile, dev); v.Status != "lock_requested" || v.BlockingRevocationID.UUID != later {
			t.Fatalf("peer list %+v", v)
		}
		if got := w.deviceBlock(dev); got.UUID != later {
			t.Fatalf("vpn_blocking_revocation_id %v, want %s", got, later)
		}
	})

	t.Run("API clock ahead", func(t *testing.T) {
		dev := w.device("ahead")
		w.report(dev, wg(profile, peerKey(3), 1))
		w.revocationAt(dev, "lock", "confirmed", dbNow.Add(time.Hour))
		w.reinstateDevice(dev)
		if w.deviceBlock(dev).Valid {
			t.Fatal("a cleared Lock from the future still blocks")
		}
		w.report(dev, wg(profile, peerKey(4), 2))
		if !slices.Contains(w.exported(profile), peerKey(4)) {
			t.Fatal("not exported after the clear and the new key")
		}
	})
}

// TestWireGuardReinstateDeviceRace is decision 98 point 4 with two transactions in both orders. Request first: a Lock
// recorded under the device lock is seen by a reinstate-vpn that waited for that lock, which refuses and writes no
// clearance. Clear first: the real Revocations.Request waits for the device lock a reinstate-vpn holds, and its new
// request blocks after both committed.
func TestWireGuardReinstateDeviceRace(t *testing.T) {
	w := newPeersWorld(t)
	profile := w.profile("10.61.0.0/24", nil)
	ctx := context.Background()

	t.Run("request first", func(t *testing.T) {
		dev := w.device("race")
		w.report(dev, wg(profile, peerKey(1), 1))
		w.revocation(dev, "lock", "expired")
		tx := w.heldTx()
		defer func() { _ = tx.Rollback(ctx) }()
		if _, err := tx.Exec(ctx, "SELECT 1 FROM device WHERE id = $1 FOR UPDATE", dev); err != nil {
			t.Fatal(err)
		}
		req := uuid.Must(uuid.NewV7())
		if _, err := tx.Exec(ctx, `INSERT INTO revocation_request (id, organization_id, device_id, action, status, requested_by, requested_at, reason)
			VALUES ($1, $2, $3, 'lock', 'requested', $4, $5, 'race')`, req, w.org, dev, uuid.New(), time.Now().Add(-time.Hour)); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			_, err := w.peers.ReinstateDevice(w.admin, dev)
			done <- err
		}()
		w.waitForLockWait()
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		wantDetail(t, "reinstate-vpn during a Lock request", <-done, "under way")
		if w.cleared(dev) != nil {
			t.Fatal("the concurrent request was cleared")
		}
		if v := w.status(profile, dev); v.Status != "lock_requested" {
			t.Fatalf("after the race: %+v", v)
		}
		w.exec("UPDATE revocation_request SET status = 'expired' WHERE id = $1", req)
		if r := w.reinstateDevice(dev); r.Cleared != 2 || !slices.Contains(w.cleared(dev), req) {
			t.Fatalf("the later clear: %+v, %v", r, w.cleared(dev))
		}
	})

	t.Run("clear first", func(t *testing.T) {
		dev := w.device("clear")
		w.report(dev, wg(profile, peerKey(2), 1))
		w.revocation(dev, "lock", "expired")
		w.reinstateDevice(dev)
		w.revocation(dev, "lock", "rejected")
		// Holding the clearance row makes reinstate-vpn wait inside its transaction, after it took the device lock.
		tx := w.heldTx()
		defer func() { _ = tx.Rollback(ctx) }()
		if _, err := tx.Exec(ctx, "SELECT 1 FROM device_vpn_clearance WHERE device_id = $1 FOR UPDATE", dev); err != nil {
			t.Fatal(err)
		}
		host := w.hostname(dev)
		cleared := make(chan error, 1)
		go func() {
			_, err := w.peers.ReinstateDevice(w.admin, dev)
			cleared <- err
		}()
		w.waitForLockWaits(1)
		revocations := app.NewRevocations(w.runner, w.orgPool, stepUpTokens{}, &fakeUninstallCache{claims: map[uuid.UUID]string{}}, true)
		requester := principal.Principal{Kind: principal.KindAdmin, ID: uuid.Must(uuid.NewV7()), Display: "alice", Role: principal.RoleOrgAdmin,
			OrganizationID: w.org, IP: "192.0.2.1", StepUpAt: time.Now(), StepUpJTI: uuid.NewString(), Subject: uuid.NewString()}
		type result struct {
			req pgstore.RevocationRequest
			err error
		}
		requested := make(chan result, 1)
		go func() {
			req, _, err := revocations.Request(httpx.WithRequestID(principal.With(ctx, requester), uuid.NewString()),
				app.RevocationInput{DeviceID: dev, Action: "lock", ConfirmHostname: host, Reason: "race"})
			requested <- result{req, err}
		}()
		w.waitForLockWaits(2)
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if err := <-cleared; err != nil {
			t.Fatalf("reinstate-vpn: %v", err)
		}
		res := <-requested
		if res.err != nil {
			t.Fatalf("Request: %v", res.err)
		}
		if got := w.deviceBlock(dev); got.UUID != res.req.ID {
			t.Fatalf("vpn_blocking_revocation_id %v, want the new request %s", got, res.req.ID)
		}
		if _, _, ok := w.bundleEntry(profile, dev); ok {
			t.Fatal("the device kept its WireGuard entry")
		}
	})

	// "request first" fails under a transaction snapshot: the snapshot would be taken before the wait and miss the
	// request. InOrg begins with the role's default isolation, which this pins for paddock_api.
	t.Run("read committed", func(t *testing.T) {
		conn, err := pgx.Connect(ctx, pgtest.SharedPaddock(t).API)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close(ctx) }()
		var level string
		if err := conn.QueryRow(ctx, "SHOW default_transaction_isolation").Scan(&level); err != nil {
			t.Fatal(err)
		}
		if level != "read committed" {
			t.Fatalf("paddock_api transactions default to %q", level)
		}
	})
}

// waitForLockWaits waits until at least n backends of the test database wait for a lock.
func (w *peersWorld) waitForLockWaits(n int) {
	w.t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for w.count("SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND datname = current_database()") < n {
		if time.Now().After(deadline) {
			w.t.Fatalf("fewer than %d backends wait for a lock", n)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestWireGuardReinstateDeviceProfiles covers a device without a peer row and a device with rows in two profiles. A
// rejected Destroy keeps the first out of every profile and its key unrecorded; one reinstate-vpn admits it, also in a
// profile created afterwards. The second leaves both exports with an expired Lock, and one reinstate-vpn renews both
// rows.
func TestWireGuardReinstateDeviceProfiles(t *testing.T) {
	w := newPeersWorld(t)
	existing := w.profile("10.65.0.0/24", nil)

	t.Run("rejected Destroy, later profile", func(t *testing.T) {
		dev := w.device("norow")
		w.revocation(dev, "destroy", "rejected")
		before := w.count("SELECT count(*) FROM action WHERE organization_id = $1", w.org)
		w.report(dev, wg(existing, peerKey(1), 1))
		if _, ok := w.row(existing, dev); ok || w.count("SELECT count(*) FROM action WHERE organization_id = $1", w.org) != before {
			t.Fatal("a blocked device without a row got a row or an event")
		}
		if _, _, ok := w.bundleEntry(existing, dev); ok || !w.deviceBlock(dev).Valid {
			t.Fatal("a blocked device without a row got the profile")
		}
		if r := w.reinstateDevice(dev); r.Peers != 0 || r.Cleared != 1 {
			t.Fatalf("reinstate-vpn: %+v", r)
		}
		later := w.profile("10.66.0.0/24", nil)
		if epoch, address, ok := w.bundleEntry(later, dev); !ok || epoch != 1 || address != "" {
			t.Fatalf("later profile: epoch %d address %q %v", epoch, address, ok)
		}
		w.report(dev, wg(later, peerKey(2), 1))
		if r, ok := w.row(later, dev); !ok || r.address == "" || r.key == nil {
			t.Fatalf("later profile row %+v %v", r, ok)
		}
		if !slices.Contains(w.exported(later), peerKey(2)) {
			t.Fatal("not in the later profile's export")
		}
	})

	t.Run("several profiles, one action", func(t *testing.T) {
		second := w.profile("10.67.0.0/24", nil)
		dev := w.device("two")
		w.report(dev, wg(existing, peerKey(3), 1), wg(second, peerKey(4), 1))
		w.revocation(dev, "lock", "expired")
		if slices.Contains(w.exported(existing), peerKey(3)) || slices.Contains(w.exported(second), peerKey(4)) {
			t.Fatal("an expired Lock left the device in an export")
		}
		if r := w.reinstateDevice(dev); r.Peers != 2 {
			t.Fatalf("reinstate-vpn: %+v", r)
		}
		if p := w.lastParams("device.vpn_reinstated"); p["peers"] != float64(2) {
			t.Fatalf("params %v", p)
		}
		for profile, key := range map[uuid.UUID]string{existing: peerKey(3), second: peerKey(4)} {
			if r, _ := w.row(profile, dev); r.epoch != 2 || r.key != nil || !slices.Contains(r.retired, key) {
				t.Fatalf("row %+v", r)
			}
		}
		w.report(dev, wg(existing, peerKey(5), 2), wg(second, peerKey(6), 2))
		if !slices.Contains(w.exported(existing), peerKey(5)) || !slices.Contains(w.exported(second), peerKey(6)) {
			t.Fatal("the new keys are not in both exports")
		}
	})
}

// TestWireGuardReinstateDeviceAccess: reinstate-vpn needs an org_admin with a fresh step-up; an operator, an auditor
// and an API token are refused, a device of another organization is not_found, and each attempt records one event.
func TestWireGuardReinstateDeviceAccess(t *testing.T) {
	w := newPeersWorld(t)
	dev := w.device("access")
	w.revocation(dev, "lock", "expired")
	token := principal.With(context.Background(), principal.Principal{Kind: principal.KindAdmin, ID: uuid.Must(uuid.NewV7()),
		Display: "ci", Role: principal.RoleOrgAdmin, OrganizationID: w.org, APITokenID: uuid.Must(uuid.NewV7()), APITokenName: "ci"})
	attempts := 0
	for name, c := range map[string]struct {
		ctx  context.Context
		code string
	}{
		"operator":        {stepped(w.org, principal.RoleOrgOperator), "forbidden"},
		"auditor":         {stepped(w.org, principal.RoleOrgAuditor), "forbidden"},
		"API token":       {token, "step_up_required"},
		"without step-up": {w.admin0(), "step_up_required"},
	} {
		_, err := w.peers.ReinstateDevice(c.ctx, dev)
		wantPeerProblem(t, name, err, c.code, http.StatusForbidden)
		attempts++
	}
	other := newHarness(t)
	otherPeers := app.NewNetworkPeers(other.runner, other.orgPool)
	_, err := otherPeers.ReinstateDevice(stepped(other.org, principal.RoleOrgAdmin), dev)
	wantPeerProblem(t, "another organization", err, "not_found", http.StatusNotFound)
	if w.cleared(dev) != nil {
		t.Fatal("a refused caller cleared the device")
	}
	if n := w.events("device.vpn_reinstated"); n != attempts {
		t.Fatalf("%d device.vpn_reinstated events, want one per attempt (%d)", n, attempts)
	}
	w.reinstateDevice(dev)
	if n := w.events("device.vpn_reinstated"); n != attempts+1 {
		t.Fatalf("%d device.vpn_reinstated events after the success", n)
	}
}

// TestDeviceVPNClearanceTable is decision 98 points 1 and 10 on the table itself: a NULL element is a check violation
// (it would unblock every request), the worker reads and never writes, the api role has no DELETE, and no role reads
// another organization's row or any row without an organization context.
func TestDeviceVPNClearanceTable(t *testing.T) {
	w := newPeersWorld(t)
	dev := w.device("table")
	ctx := context.Background()
	checkViolation := func(what, sql string, args ...any) {
		t.Helper()
		_, err := w.super.Exec(ctx, sql, args...)
		var pg *pgconn.PgError
		if !errors.As(err, &pg) || pg.Code != "23514" {
			t.Fatalf("%s: %v, want a check violation", what, err)
		}
	}
	checkViolation("insert with a NULL element", `INSERT INTO device_vpn_clearance (device_id, organization_id, cleared_request_ids)
		VALUES ($1, $2, ARRAY[NULL]::uuid[])`, dev, w.org)
	w.exec("INSERT INTO device_vpn_clearance (device_id, organization_id, cleared_request_ids) VALUES ($1, $2, $3)", dev, w.org, []uuid.UUID{uuid.New()})
	checkViolation("append a NULL element", "UPDATE device_vpn_clearance SET cleared_request_ids = cleared_request_ids || NULL::uuid WHERE device_id = $1", dev)

	env := pgtest.SharedPaddock(t)
	for _, role := range []struct {
		name, dsn string
		writes    []string
	}{
		{"worker", env.Worker, []string{"INSERT", "UPDATE", "DELETE"}},
		{"api", env.API, []string{"DELETE"}},
	} {
		conn, err := pgx.Connect(ctx, role.dsn)
		if err != nil {
			t.Fatal(err)
		}
		query := func(org uuid.UUID, sql string, args ...any) (int64, error) {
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
			tag, err := tx.Exec(ctx, sql, args...)
			return tag.RowsAffected(), err
		}
		read := "SELECT device_id FROM device_vpn_clearance"
		if n, err := query(w.org, read); err != nil || n != 1 {
			t.Fatalf("%s reads its organization: %d rows, %v", role.name, n, err)
		}
		if n, err := query(uuid.New(), read); err != nil || n != 0 {
			t.Fatalf("%s reads another organization: %d rows, %v", role.name, n, err)
		}
		if _, err := query(uuid.Nil, read); err == nil {
			t.Fatalf("%s read without an organization context, want the policy to fail closed", role.name)
		}
		for _, write := range role.writes {
			var sql string
			switch write {
			case "INSERT":
				sql = "INSERT INTO device_vpn_clearance (device_id, organization_id, cleared_request_ids) VALUES ('" +
					w.device("w").String() + "', '" + w.org.String() + "', '{}')"
			case "UPDATE":
				sql = "UPDATE device_vpn_clearance SET cleared_request_ids = '{}'"
			case "DELETE":
				sql = "DELETE FROM device_vpn_clearance"
			}
			_, err := query(w.org, sql)
			var pg *pgconn.PgError
			if !errors.As(err, &pg) || pg.Code != "42501" {
				t.Errorf("%s %s: %v, want permission denied", role.name, write, err)
			}
		}
		_ = conn.Close(ctx)
	}
}
