package app

import (
	"bytes"
	"context"
	"encoding/base64"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/phischl/paddock-mdm/pkg/protocol"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
	"github.com/phischl/paddock-mdm/server/internal/principal"
	"github.com/phischl/paddock-mdm/server/internal/testsupport/pgtest"
)

// raceKey is a 32-byte WireGuard public key of one repeated byte.
func raceKey(b byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)) }

// keyRace is an organization with one active device and one WireGuard profile for every device, and two NetworkPeers
// on the worker's pool: subject records the key under test, racer changes the peer row from subject's afterPlan.
type keyRace struct {
	super          *pgx.Conn
	sys            context.Context
	org, dev, prof uuid.UUID
	racer, subject *NetworkPeers
}

func newKeyRace(t *testing.T) keyRace {
	t.Helper()
	env := pgtest.SharedPaddock(t)
	ctx := context.Background()
	pool, err := db.NewOrgPool(ctx, env.Worker, db.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	super, err := pgx.Connect(ctx, env.Super)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = super.Close(ctx) })
	r := keyRace{super: super, org: uuid.Must(uuid.NewV7()), dev: uuid.Must(uuid.NewV7()), prof: uuid.Must(uuid.NewV7())}
	for _, sql := range []struct {
		q    string
		args []any
	}{
		{"INSERT INTO organization (id, slug, name, status) VALUES ($1, $2, 'K', 'active')", []any{r.org, "k" + r.org.String()[24:]}},
		{"INSERT INTO device (id, organization_id, hostname, state) VALUES ($1, $2, 'h', 'active')", []any{r.dev, r.org}},
		{`INSERT INTO network_wireguard_profile (id, organization_id, name, address_pool, peer_public_key, peer_endpoint,
			peer_allowed_ips) VALUES ($1, $2, 'vpn', '10.30.0.0/24', $3, 'vpn.example.org:51820', '{10.0.0.0/8}')`,
			[]any{r.prof, r.org, raceKey(0xee)}},
	} {
		if _, err := super.Exec(ctx, sql.q, sql.args...); err != nil {
			t.Fatal(err)
		}
	}
	runner := NewActionRunner(pool, nil, func(context.Context) string { return uuid.NewString() })
	r.sys = principal.With(ctx, principal.Principal{Kind: principal.KindSystem, Display: "worker", OrganizationID: r.org})
	r.racer, r.subject = NewNetworkPeers(runner, pool), NewNetworkPeers(runner, pool)
	return r
}

func (r keyRace) key(b byte) []protocol.WireGuardKey {
	return []protocol.WireGuardKey{{ProfileID: r.prof.String(), PublicKey: raceKey(b), KeyEpoch: 1}}
}

func (r keyRace) count(t *testing.T, sql string, args ...any) int {
	t.Helper()
	var n int
	if err := r.super.QueryRow(context.Background(), sql, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestWireGuardKeyAfterRowChanged (PDK-1463): a device reports a key once (plan M22 decision 32), so a key whose peer
// row another check-in changed between the first decision and the action is decided again and recorded, not dropped.
func TestWireGuardKeyAfterRowChanged(t *testing.T) {
	r := newKeyRace(t)
	raced := false
	r.subject.afterPlan = func(ctx context.Context) error {
		if raced {
			return nil
		}
		raced = true
		return r.racer.RecordKeys(ctx, r.dev, r.key(1))
	}
	if err := r.subject.RecordKeys(r.sys, r.dev, r.key(2)); err != nil {
		t.Fatal(err)
	}
	if !raced {
		t.Fatal("the hook did not run; the test proves nothing")
	}
	if r.count(t, "SELECT count(*) FROM network_wireguard_peer WHERE profile_id = $1 AND device_id = $2 AND public_key = $3",
		r.prof, r.dev, raceKey(2)) != 1 {
		t.Fatal("the key reported while another check-in changed the peer row was dropped")
	}
	if n := r.count(t, `SELECT count(*) FROM action WHERE organization_id = $1 AND code = 'device.wireguard_key_changed'
		AND outcome = 'success'`, r.org); n != 1 {
		t.Fatalf("%d device.wireguard_key_changed events, want 1", n)
	}
}

// TestWireGuardKeyRowKeepsChanging (PDK-1463): a row that changes the decision before every action (it is removed and
// created anew with another key in turn) ends the rounds with an error, so the worker delivers the check-in again
// instead of acknowledging a dropped key.
func TestWireGuardKeyRowKeepsChanging(t *testing.T) {
	r := newKeyRace(t)
	if err := r.racer.RecordKeys(r.sys, r.dev, r.key(10)); err != nil {
		t.Fatal(err)
	}
	rounds := 0
	r.subject.afterPlan = func(ctx context.Context) error {
		rounds++
		if rounds%2 == 1 {
			_, err := r.super.Exec(ctx, "DELETE FROM network_wireguard_peer WHERE device_id = $1", r.dev)
			return err
		}
		return r.racer.RecordKeys(ctx, r.dev, r.key(byte(10+rounds)))
	}
	if err := r.subject.RecordKeys(r.sys, r.dev, r.key(2)); err == nil {
		t.Fatal("a key the row never let through was acknowledged")
	}
	if rounds != maxKeyDecisions {
		t.Fatalf("%d rounds, want %d", rounds, maxKeyDecisions)
	}
	if r.count(t, "SELECT count(*) FROM network_wireguard_peer WHERE device_id = $1 AND public_key = $2", r.dev, raceKey(2)) != 0 {
		t.Fatal("the key was stored although every decision raced")
	}
}
