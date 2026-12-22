package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"testing"
	"time"

	"github.com/phischl/paddock-mdm/agent/internal/client"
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

// tunnelTransport fails every request without a response while broken is set and the connection is active: a VPN
// profile whose routes swallow the server's traffic.
type tunnelTransport struct {
	sys    *fakesys.System
	uuid   string
	broken bool
	// dead fails every request without a response, whatever the tunnel: the server is unreachable on any route.
	dead bool
	next http.RoundTripper
	// drops records each DropConnections of the client: whether it came before the guard took the connection down.
	drops []bool
}

func (tt *tunnelTransport) CloseIdleConnections() {
	tt.drops = append(tt.drops, !slices.Contains(tt.sys.Calls, "nmcli connection down uuid "+tt.uuid))
}

func (tt *tunnelTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if tt.dead || tt.broken && slices.Contains(tt.sys.ActiveConnections, tt.uuid) {
		return nil, errors.New("connect: no route to host")
	}
	return tt.next.RoundTrip(r)
}

// TestCheckinNetworkGuard (plan M22 decisions 59 and 60): answers with 401, 426 and 503 reach the server and do not
// count; two check-ins without a response followed by one that succeeds do nothing; the third without a response in a
// row, with the Paddock WireGuard connection up, takes it down once and checks in again at once, which succeeds.
// Every check-in without a response, and only those, drops the pooled connections before the guard is consulted, so
// the probe dials anew (PDK-1460); a probe that gets no response drops them again.
func TestCheckinNetworkGuard(t *testing.T) {
	t.Run("probe reaches the server", func(t *testing.T) { checkinNetworkGuard(t, false) })
	t.Run("probe without a response", func(t *testing.T) { checkinNetworkGuard(t, true) })
}

func checkinNetworkGuard(t *testing.T, probeFails bool) {
	g := testgw.New(t)
	g.Checkin.NextCheckinS = 3600
	a := newAgent(t, g)
	sys := fakesys.New()
	net := &reconcile.Network{Sys: sys}
	a.d.Network = net
	r, err := reconcile.NetworkResource(&bundle.Bundle{DeviceID: a.st.DeviceID, Network: &bundle.Network{WireGuard: []bundle.NetworkWireGuard{{
		ID: "30000000-0000-4000-8000-000000000004", Name: "vpn", KeyEpoch: 1, Address: "10.20.0.7/22",
		Peer: bundle.NetworkWireGuardPeer{PublicKey: "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=", Endpoint: "vpn.example.com:51820",
			AllowedIPs: []string{"0.0.0.0/0"}}}}}})
	if err != nil {
		t.Fatal(err)
	}
	if res := net.Apply(context.Background(), r); res.Status != reconcile.Changed {
		t.Fatalf("%+v", res)
	}
	m := regexp.MustCompile(`(?m)^uuid=(.+)$`).FindSubmatch(sys.Files[reconcile.NetworkConnectionsDir+"/paddock-vpn.nmconnection"].Data)
	if m == nil {
		t.Fatal("no connection uuid")
	}
	u := string(m[1])
	sys.Connections = map[string]string{u: "paddock-vpn:wireguard"}
	sys.ActiveConnections = []string{u}
	tt := &tunnelTransport{sys: sys, uuid: u, next: g.Server.Client().Transport}
	a.d.Client = client.NewWithHTTP(g.URL, &http.Client{Transport: tt}, a.d.Key, time.Now)
	downs := func() int {
		n := 0
		for _, c := range sys.Calls {
			if c == "nmcli connection down uuid "+u {
				n++
			}
		}
		return n
	}
	checkins := func() int {
		g.Mu.Lock()
		defer g.Mu.Unlock()
		return len(g.Checkins)
	}

	for _, status := range []int{http.StatusUnauthorized, http.StatusUpgradeRequired, http.StatusServiceUnavailable, http.StatusServiceUnavailable} {
		g.Mu.Lock()
		g.CheckinFail = status
		g.Mu.Unlock()
		a.Cycle(context.Background())
	}
	g.Mu.Lock()
	g.CheckinFail = 0
	g.Mu.Unlock()
	if downs() != 0 {
		t.Fatalf("answered check-ins triggered the guard: %v", sys.Calls)
	}
	tt.broken = true
	a.Cycle(context.Background())
	a.Cycle(context.Background())
	tt.broken = false
	a.Cycle(context.Background())
	tt.broken = true
	a.Cycle(context.Background())
	a.Cycle(context.Background())
	if downs() != 0 {
		t.Fatalf("the guard acted before three failures in a row: %v", sys.Calls)
	}
	if len(tt.drops) != 4 {
		t.Fatalf("%d connection drops after four check-ins without a response", len(tt.drops))
	}
	before := checkins()
	if probeFails {
		tt.dead = true
		if d := a.Cycle(context.Background()); d == 3600*time.Second {
			t.Fatalf("next check-in in %v after a failed probe", d)
		}
		if downs() != 1 || checkins() != before {
			t.Fatalf("downs %d, check-ins %d after %d: %v", downs(), checkins(), before, sys.Calls)
		}
		if len(tt.drops) != 6 || !tt.drops[4] || tt.drops[5] {
			t.Fatalf("connection drops %v: want a fifth before the guard's down and a sixth after the probe", tt.drops)
		}
		return
	}
	if d := a.Cycle(context.Background()); d != 3600*time.Second {
		t.Fatalf("next check-in in %v after the probe", d)
	}
	if downs() != 1 || slices.Contains(sys.ActiveConnections, u) || checkins() != before+1 {
		t.Fatalf("downs %d, check-ins %d after %d: %v", downs(), checkins(), before, sys.Calls)
	}
	if len(tt.drops) != 5 || !tt.drops[4] {
		t.Fatalf("connection drops %v: want a fifth one before the guard's down", tt.drops)
	}
}
