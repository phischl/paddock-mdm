package worker

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/ingest"
	"github.com/phischl/paddock-mdm/server/internal/platform/httpx"
)

// TestHeartbeatSecretsKeyNotCoalesced (plan M22 decision 16): the agent reports its encryption key only until a
// check-in with it succeeded, so a heartbeat the coalescing skips still stores the key it carries.
func TestHeartbeatSecretsKeyNotCoalesced(t *testing.T) {
	f := newFixture(t)
	runner := app.NewActionRunner(f.pool, nil, httpx.RequestID)
	r := NewReports(app.NewDeviceReports(runner, f.pool), app.NewDeviceCommands(runner, f.pool), f.cache)
	ctx := context.Background()
	dev := f.device(t, "active")
	now := time.Now().UTC()
	key := make([]byte, 32)
	key[0] = 0x7e
	for i, k := range [][]byte{nil, key} {
		b, _ := json.Marshal(ingest.Heartbeat{DeviceID: dev, OrganizationID: f.org, ReceivedAt: now.Add(time.Duration(i) * time.Second),
			AgentVersion: "0.1.0-alpha.13", Health: json.RawMessage(`{}`), Seq: int64(i + 1), SecretsPublicKey: k})
		if o := r.heartbeat(ctx, "k"+string(rune('0'+i)), b); o != ack {
			t.Fatalf("heartbeat %d: %v", i, o)
		}
	}
	if f.count(t, "SELECT count(*) FROM device_status WHERE device_id = $1 AND last_seq = 1", dev) != 1 {
		t.Fatal("the second heartbeat was not coalesced; the test proves nothing")
	}
	if f.count(t, "SELECT count(*) FROM device WHERE id = $1 AND secrets_public_key = $2", dev, key) != 1 {
		t.Fatal("the key of a coalesced heartbeat was lost")
	}
}
