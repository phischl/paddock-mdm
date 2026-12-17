package agent

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/phischl/paddock-mdm/agent/internal/reconcile"
	"github.com/phischl/paddock-mdm/agent/internal/reconcile/fakesys"
	"github.com/phischl/paddock-mdm/agent/internal/testgw"
	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/pkg/protocol"
)

// TestCheckinWireGuardKeys (plan M22 decision 32): the check-in carries the WireGuard public keys when they changed,
// again after a failed check-in until one succeeded, then not until a day has passed or the keys change; a device
// without keys sends none, and keys that are gone are reported once as an empty list.
func TestCheckinWireGuardKeys(t *testing.T) {
	g := testgw.New(t)
	g.Checkin.NextCheckinS = 3600
	a := newAgent(t, g)
	now := time.Date(2026, 12, 16, 8, 0, 0, 0, time.UTC)
	a.d.Now = func() time.Time { return now }
	sys := fakesys.New()
	net := &reconcile.Network{Sys: sys}
	a.d.Network = net
	wg := func(epoch int64) *bundle.Bundle {
		return &bundle.Bundle{DeviceID: "0f1e2d3c-4b5a-4968-8776-a5b4c3d2e1f0", Network: &bundle.Network{WireGuard: []bundle.NetworkWireGuard{{
			ID: "30000000-0000-4000-8000-000000000004", Name: "vpn", KeyEpoch: epoch,
			Peer: bundle.NetworkWireGuardPeer{PublicKey: "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=", Endpoint: "vpn.example.com:51820",
				AllowedIPs: []string{"10.20.0.0/16"}}}}}}
	}
	applyNet := func(b *bundle.Bundle) {
		t.Helper()
		r, err := reconcile.NetworkResource(b)
		if err != nil {
			t.Fatal(err)
		}
		if res := net.Apply(context.Background(), r); res.Status == reconcile.Error {
			t.Fatalf("%+v", res)
		}
	}
	sent := func(step string) *protocol.NetworkHealth {
		t.Helper()
		a.Cycle(context.Background())
		var h struct {
			Network *protocol.NetworkHealth `json:"network"`
		}
		if err := json.Unmarshal(lastCheckin(t, g).Health, &h); err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		return h.Network
	}

	if n := sent("no keys"); n != nil {
		t.Fatalf("no keys: %+v", n)
	}
	applyNet(wg(1))
	first := sent("first key")
	if first == nil || len(first.WireGuard) != 1 || first.WireGuard[0].KeyEpoch != 1 || first.WireGuard[0].PublicKey == "" {
		t.Fatalf("first key: %+v", first)
	}
	if n := sent("acknowledged"); n != nil {
		t.Fatalf("acknowledged keys sent again: %+v", n)
	}
	applyNet(wg(2))
	g.Mu.Lock()
	g.CheckinFail = 503
	g.Mu.Unlock()
	if n := sent("rotated, check-in fails"); n == nil || n.WireGuard[0].KeyEpoch != 2 {
		t.Fatalf("rotated key: %+v", n)
	}
	g.Mu.Lock()
	g.CheckinFail = 0
	g.Mu.Unlock()
	if n := sent("after the failure"); n == nil || n.WireGuard[0].KeyEpoch != 2 {
		t.Fatalf("not resent after the failure: %+v", n)
	}
	if n := sent("acknowledged again"); n != nil {
		t.Fatalf("%+v", n)
	}
	now = now.Add(25 * time.Hour)
	if n := sent("a day later"); n == nil || n.WireGuard[0].KeyEpoch != 2 {
		t.Fatalf("daily resend: %+v", n)
	}
	applyNet(&bundle.Bundle{})
	if n := sent("keys gone"); n == nil || len(n.WireGuard) != 0 {
		t.Fatalf("keys gone: %+v", n)
	}
	now = now.Add(25 * time.Hour)
	if n := sent("no keys, a day later"); n != nil {
		t.Fatalf("empty list resent: %+v", n)
	}
}
