package worker

import (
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

// TestHeartbeatWireGuardKeysNotCoalesced (PDK-1459): the agent reports a new WireGuard key once and resends it only
// after 24 hours, so a heartbeat the coalescing skips still stores the key it carries.
func TestHeartbeatWireGuardKeysNotCoalesced(t *testing.T) {
	f := newFixture(t)
	runner := app.NewActionRunner(f.pool, nil, httpx.RequestID)
	r := NewReports(app.NewDeviceReports(runner, f.pool), app.NewDeviceCommands(runner, f.pool), f.cache)
	ctx := context.Background()
	dev := f.device(t, "active")
	profile := uuid.Must(uuid.NewV7())
	if _, err := f.super.Exec(ctx, `INSERT INTO network_wireguard_profile (id, organization_id, name, address_pool,
		peer_public_key, peer_endpoint, peer_allowed_ips) VALUES ($1, $2, 'vpn', '10.20.0.0/24', $3, 'vpn.example.org:51820',
		'{10.0.0.0/8}')`, profile, f.org, base64.StdEncoding.EncodeToString(make([]byte, 32))); err != nil {
		t.Fatal(err)
	}
	key := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	withKey, err := json.Marshal(map[string]any{"network": protocol.NetworkHealth{WireGuard: []protocol.WireGuardKey{
		{ProfileID: profile.String(), PublicKey: key, KeyEpoch: 1}}}})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for i, health := range []json.RawMessage{json.RawMessage(`{}`), withKey} {
		b, _ := json.Marshal(ingest.Heartbeat{DeviceID: dev, OrganizationID: f.org, ReceivedAt: now.Add(time.Duration(i) * time.Second),
			AgentVersion: "0.1.0-alpha.13", Health: health, Seq: int64(i + 1)})
		if o := r.heartbeat(ctx, "w"+string(rune('0'+i)), b); o != ack {
			t.Fatalf("heartbeat %d: %v", i, o)
		}
	}
	if f.count(t, "SELECT count(*) FROM device_status WHERE device_id = $1 AND last_seq = 1", dev) != 1 {
		t.Fatal("the second heartbeat was not coalesced; the test proves nothing")
	}
	if f.count(t, "SELECT count(*) FROM network_wireguard_peer WHERE profile_id = $1 AND device_id = $2 AND public_key = $3",
		profile, dev, key) != 1 {
		t.Fatal("the WireGuard key of a coalesced heartbeat was lost")
	}
}
