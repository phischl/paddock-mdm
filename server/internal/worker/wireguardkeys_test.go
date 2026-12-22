package worker

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/pkg/protocol"
	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/ingest"
	"github.com/phischl/paddock-mdm/server/internal/platform/httpx"
)

// wgKey is a 32-byte WireGuard public key of one repeated byte.
func wgKey(b byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)) }

// TestHeartbeatWireGuardKeysNotCoalesced (PDK-1459, plan M22 decision 128): the agent reports a changed WireGuard key
// once and resends it only after 24 hours, so a heartbeat the coalescing skips still has its keys weighed.
func TestHeartbeatWireGuardKeysNotCoalesced(t *testing.T) {
	f := newFixture(t)
	runner := app.NewActionRunner(f.pool, nil, httpx.RequestID)
	r := NewReports(app.NewDeviceReports(runner, f.pool), app.NewDeviceCommands(runner, f.pool), f.cache)
	ctx := context.Background()
	profile := uuid.Must(uuid.NewV7())
	if _, err := f.super.Exec(ctx, `INSERT INTO network_wireguard_profile (id, organization_id, name, address_pool,
		peer_public_key, peer_endpoint, peer_allowed_ips) VALUES ($1, $2, 'vpn', '10.20.0.0/24', $3, 'vpn.example.org:51820',
		'{10.0.0.0/8}')`, profile, f.org, wgKey(0xee)); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	heartbeat := func(t *testing.T, dev uuid.UUID, i int, key string, epoch int64, clone bool) []byte {
		t.Helper()
		health := json.RawMessage(`{}`)
		if key != "" {
			health, _ = json.Marshal(map[string]any{"network": protocol.NetworkHealth{WireGuard: []protocol.WireGuardKey{
				{ProfileID: profile.String(), PublicKey: key, KeyEpoch: epoch}}}})
		}
		b, _ := json.Marshal(ingest.Heartbeat{DeviceID: dev, OrganizationID: f.org, ReceivedAt: now.Add(time.Duration(i) * time.Second),
			AgentVersion: "0.1.0-alpha.13", Health: health, Seq: int64(i + 1), CloneSuspected: clone})
		return b
	}
	deliver := func(t *testing.T, id string, body []byte) {
		t.Helper()
		if o := r.heartbeat(ctx, id, body); o != ack {
			t.Fatalf("heartbeat %s: %v", id, o)
		}
	}
	// coalesced sends a heartbeat without keys and then the given one inside the interval, and fails unless the second
	// was coalesced.
	coalesced := func(t *testing.T, dev uuid.UUID, second []byte) {
		t.Helper()
		deliver(t, dev.String()+"-0", heartbeat(t, dev, 0, "", 0, false))
		deliver(t, dev.String()+"-1", second)
		if f.count(t, "SELECT count(*) FROM device_status WHERE device_id = $1 AND last_seq = 1", dev) != 1 {
			t.Fatal("the second heartbeat was not coalesced; the test proves nothing")
		}
	}
	events := func(t *testing.T, code string, dev uuid.UUID) int {
		t.Helper()
		return f.count(t, `SELECT count(*) FROM action WHERE organization_id = $1 AND code = $2 AND actor ->> 'id' = $3`,
			f.org, code, dev.String())
	}
	stored := func(t *testing.T, dev uuid.UUID, key string) int {
		t.Helper()
		return f.count(t, `SELECT count(*) FROM network_wireguard_peer WHERE profile_id = $1 AND device_id = $2
			AND public_key = $3 AND address IS NOT NULL`, profile, dev, key)
	}

	t.Run("first key", func(t *testing.T) {
		dev := f.device(t, "active")
		coalesced(t, dev, heartbeat(t, dev, 1, wgKey(1), 1, false))
		if stored(t, dev, wgKey(1)) != 1 {
			t.Fatal("the WireGuard key of a coalesced heartbeat was lost")
		}
		if n := events(t, "network_profile.peer_added", dev); n != 1 {
			t.Fatalf("%d network_profile.peer_added, want 1", n)
		}
		if f.count(t, `SELECT count(*) FROM outbox WHERE payload ->> 'scope' = 'device' AND payload ->> 'id' = $1`, dev.String()) < 1 {
			t.Fatal("no state change was queued for the device")
		}
	})

	t.Run("rotation", func(t *testing.T) {
		dev := f.device(t, "active")
		if _, err := f.super.Exec(ctx, `INSERT INTO network_wireguard_peer (profile_id, device_id, organization_id, address,
			public_key, key_epoch, rotation_requested_at) VALUES ($1, $2, $3, '10.20.0.200', $4, 2, now())`,
			profile, dev, f.org, wgKey(2)); err != nil {
			t.Fatal(err)
		}
		coalesced(t, dev, heartbeat(t, dev, 1, wgKey(3), 2, false))
		if stored(t, dev, wgKey(3)) != 1 {
			t.Fatal("the rotated key of a coalesced heartbeat was lost")
		}
		if n := f.count(t, `SELECT count(*) FROM action WHERE organization_id = $1 AND code = 'device.wireguard_key_changed'
			AND actor ->> 'id' = $2 AND params ->> 'cause' = 'rotation'`, f.org, dev.String()); n != 1 {
			t.Fatalf("%d device.wireguard_key_changed with cause rotation, want 1", n)
		}
	})

	t.Run("suspected clone", func(t *testing.T) {
		dev := f.device(t, "active")
		coalesced(t, dev, heartbeat(t, dev, 1, wgKey(4), 1, true))
		if f.count(t, "SELECT count(*) FROM network_wireguard_peer WHERE device_id = $1", dev) != 0 {
			t.Fatal("the key of a suspected clone's heartbeat was stored")
		}
		if f.count(t, `SELECT count(*) FROM action WHERE organization_id = $1 AND actor ->> 'id' = $2 AND code IN
			('network_profile.peer_added', 'device.wireguard_key_changed', 'device.wireguard_key_rejected')`, f.org, dev.String()) != 0 {
			t.Fatal("the key of a suspected clone's heartbeat recorded an event")
		}
	})

	t.Run("delivered twice", func(t *testing.T) {
		dev := f.device(t, "active")
		second := heartbeat(t, dev, 1, wgKey(5), 1, false)
		coalesced(t, dev, second)
		deliver(t, dev.String()+"-1", second)
		if f.count(t, "SELECT count(*) FROM network_wireguard_peer WHERE device_id = $1", dev) != 1 || stored(t, dev, wgKey(5)) != 1 {
			t.Fatal("the heartbeat delivered twice did not leave exactly one row with its key")
		}
		if n := events(t, "network_profile.peer_added", dev); n != 1 {
			t.Fatalf("%d network_profile.peer_added, want 1", n)
		}
	})
}
