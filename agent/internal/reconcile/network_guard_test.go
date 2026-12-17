package reconcile_test

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/phischl/paddock-mdm/agent/internal/reconcile"
	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/pkg/protocol"
)

// guardFixture is a network reconciler with the WireGuard test profile applied and its connection active, a clock and
// an event log.
type guardFixture struct {
	*netFixture
	now    time.Time
	events []string
	data   []any
	uuid   string
}

func autoconnect(g *bundle.NetworkWireGuard) { g.Autoconnect = true }

func newGuardFixture(t *testing.T, mutate ...func(*bundle.NetworkWireGuard)) *guardFixture {
	t.Helper()
	f := &guardFixture{netFixture: newNetFixture(t), now: time.Date(2026, 12, 16, 8, 0, 0, 0, time.UTC)}
	f.wire()
	if res := f.apply(t, vpnBundle(1, mutate...)); res.Status != reconcile.Changed {
		t.Fatalf("%+v", res)
	}
	f.uuid = vpnUUID(t, f.netFixture, netVPNKeyfile)
	f.sys.Connections = map[string]string{f.uuid: "paddock-vpn:wireguard"}
	f.sys.ActiveConnections = []string{f.uuid}
	f.sys.TakeCalls()
	return f
}

// wire connects the fixture's clock and event log to f.n (again after a restart replaced it).
func (f *guardFixture) wire() {
	f.n.Now = func() time.Time { return f.now }
	f.n.Events = &reconcile.Events{Emit: func(typ string, data any) {
		f.events = append(f.events, typ)
		f.data = append(f.data, data)
	}}
}

func (f *guardFixture) fail(t *testing.T) bool {
	t.Helper()
	return f.n.GuardCheckin(context.Background(), netDevice, false)
}

// trigger fails three check-ins and expects the guard to ask for the probe at the third.
func (f *guardFixture) trigger(t *testing.T) {
	t.Helper()
	for i := 1; i <= reconcile.GuardTrigger; i++ {
		if probe := f.fail(t); probe != (i == reconcile.GuardTrigger) {
			t.Fatalf("failure %d: probe %v", i, probe)
		}
	}
}

func (f *guardFixture) keyfile(t *testing.T) string { return string(f.file(t, netVPNKeyfile).Data) }

func downs(calls []string, u string) int {
	n := 0
	for _, c := range calls {
		if c == "nmcli connection down uuid "+u {
			n++
		}
	}
	return n
}

// TestNetworkGuardTrigger (plan M22 decisions 59 and 60): two failed check-ins followed by a reached one do nothing;
// three in a row with the watched connection active take it down once and ask for one probe.
func TestNetworkGuardTrigger(t *testing.T) {
	f := newGuardFixture(t)
	f.fail(t)
	f.fail(t)
	if f.n.GuardCheckin(context.Background(), netDevice, true) {
		t.Fatal("a reached check-in asked for a probe")
	}
	for i := 0; i < 2; i++ {
		if f.fail(t) {
			t.Fatal("the count did not restart after the reached check-in")
		}
	}
	if calls := f.sys.TakeCalls(); downs(calls, f.uuid) != 0 {
		t.Fatalf("calls %v", calls)
	}
	if !f.fail(t) {
		t.Fatal("the third failure in a row did not ask for a probe")
	}
	if calls := f.sys.TakeCalls(); downs(calls, f.uuid) != 1 || slices.Contains(f.sys.ActiveConnections, f.uuid) {
		t.Fatalf("calls %v", calls)
	}
	if len(f.events) != 0 {
		t.Fatalf("events before the probe: %v", f.events)
	}
}

// TestNetworkGuardForeignConnections (decision 59, ticket criterion): a WireGuard connection that is not in the
// record, one named like Paddock's with another UUID, and a Wi-Fi connection named paddock-x are never taken down,
// and do not count as watched.
func TestNetworkGuardForeignConnections(t *testing.T) {
	f := newGuardFixture(t)
	foreignWG, sameName, wifi := "aaaaaaaa-0000-4000-8000-000000000001", "aaaaaaaa-0000-4000-8000-000000000002", "aaaaaaaa-0000-4000-8000-000000000003"
	f.sys.Connections[foreignWG] = "paddock-other:wireguard"
	f.sys.Connections[sameName] = "paddock-vpn:wireguard"
	f.sys.Connections[wifi] = "paddock-x:802-11-wireless"
	f.sys.ActiveConnections = []string{foreignWG, sameName, wifi}
	for i := 0; i < 5; i++ {
		if f.fail(t) {
			t.Fatal("foreign connections triggered the guard")
		}
	}
	f.sys.ActiveConnections = append(f.sys.ActiveConnections, f.uuid)
	f.trigger(t)
	calls := f.sys.TakeCalls()
	for _, u := range []string{foreignWG, sameName, wifi} {
		if strings.Contains(strings.Join(calls, "\n"), "down uuid "+u) {
			t.Fatalf("foreign connection %s taken down: %v", u, calls)
		}
	}
	if downs(calls, f.uuid) != 1 {
		t.Fatalf("calls %v", calls)
	}
}

// TestNetworkGuardHoldSeries (decision 61): a probe that reached the server keeps an autoconnect profile's keyfile at
// autoconnect=false for 300 s, then writes it as the bundle says and reloads; the next rounds of the series hold 900 s,
// 3600 s and 3600 s; the whole series emits one network.profile_disabled. A drift pass during a hold keeps the hold.
func TestNetworkGuardHoldSeries(t *testing.T) {
	f := newGuardFixture(t, autoconnect)
	bundled := f.keyfile(t)
	for round, hold := range []time.Duration{300 * time.Second, 900 * time.Second, 3600 * time.Second, 3600 * time.Second} {
		f.sys.ActiveConnections = []string{f.uuid}
		f.trigger(t)
		f.n.GuardProbe(context.Background(), true)
		calls := f.sys.TakeCalls()
		if !strings.Contains(f.keyfile(t), "\nautoconnect=false\n") || !slices.Contains(calls, "nmcli connection reload") {
			t.Fatalf("round %d: keyfile %q calls %v", round+1, f.keyfile(t), calls)
		}
		if hasCall(calls, "nmcli --wait") || slices.Contains(f.sys.ActiveConnections, f.uuid) {
			t.Fatalf("round %d: the connection came back: %v", round+1, calls)
		}
		if res := f.apply(t, vpnBundle(1, autoconnect)); res.Status != reconcile.OK {
			t.Fatalf("round %d: drift pass during the hold %+v", round+1, res)
		}
		f.now = f.now.Add(hold - time.Second)
		f.n.GuardTick(context.Background())
		if calls := f.sys.TakeCalls(); len(calls) != 0 || !strings.Contains(f.keyfile(t), "\nautoconnect=false\n") {
			t.Fatalf("round %d: the hold ended early: %v", round+1, calls)
		}
		f.now = f.now.Add(time.Second)
		f.n.GuardTick(context.Background())
		calls = slices.DeleteFunc(f.sys.TakeCalls(), func(c string) bool { return c == "write "+netRecord })
		if f.keyfile(t) != bundled || !slices.Equal(calls, []string{"write " + netVPNKeyfile, "nmcli connection reload"}) {
			t.Fatalf("round %d: after the hold: calls %v", round+1, calls)
		}
		if res := f.apply(t, vpnBundle(1, autoconnect)); res.Status != reconcile.OK {
			t.Fatalf("round %d: drift pass after the hold %+v", round+1, res)
		}
	}
	if !slices.Equal(f.events, []string{protocol.EventNetworkProfileDisabled}) {
		t.Fatalf("events %v", f.events)
	}
	if d := f.data[0].(protocol.NetworkProfileDisabled); d.ProfileID != netWGID || d.Reason != protocol.NetworkReasonServerUnreachable || d.HoldSeconds != 300 {
		t.Fatalf("event %+v", d)
	}
}

// TestNetworkGuardNoAutoconnect (decision 61): a profile without autoconnect gets no hold; its keyfile stays as it is
// and the agent never brings it up.
func TestNetworkGuardNoAutoconnect(t *testing.T) {
	f := newGuardFixture(t)
	bundled := f.keyfile(t)
	f.trigger(t)
	f.n.GuardProbe(context.Background(), true)
	f.now = f.now.Add(2 * time.Hour)
	f.n.GuardTick(context.Background())
	if calls := f.sys.TakeCalls(); f.keyfile(t) != bundled || hasCall(calls, "write "+netVPNKeyfile) || hasCall(calls, "nmcli --wait") {
		t.Fatalf("calls %v", calls)
	}
	if len(f.data) != 1 || f.data[0].(protocol.NetworkProfileDisabled).HoldSeconds != 0 {
		t.Fatalf("events %+v", f.data)
	}
}

// TestNetworkGuardSeriesEnd (decision 61): a reached check-in while the connection is active ends the series with
// connected; a changed profile with profile_changed (its keyfile is written as the bundle says, also during a hold); a
// removed profile with profile_removed. Each emits one network.profile_enabled.
func TestNetworkGuardSeriesEnd(t *testing.T) {
	open := func(t *testing.T) *guardFixture {
		f := newGuardFixture(t, autoconnect)
		f.trigger(t)
		f.n.GuardProbe(context.Background(), true)
		f.sys.TakeCalls()
		return f
	}
	ended := func(t *testing.T, f *guardFixture, reason string) {
		t.Helper()
		if !slices.Equal(f.events, []string{protocol.EventNetworkProfileDisabled, protocol.EventNetworkProfileEnabled}) {
			t.Fatalf("events %v", f.events)
		}
		if e := f.data[1].(protocol.NetworkProfileEnabled); e.ProfileID != netWGID || e.Reason != reason {
			t.Fatalf("event %+v", e)
		}
		if strings.Contains(string(f.file(t, netRecord).Data), "series") {
			t.Fatalf("series kept: %s", f.file(t, netRecord).Data)
		}
	}
	t.Run("connected", func(t *testing.T) {
		f := open(t)
		f.n.GuardCheckin(context.Background(), netDevice, true)
		if len(f.events) != 1 {
			t.Fatalf("a series ended while the connection was down: %v", f.events)
		}
		f.now = f.now.Add(300 * time.Second)
		f.n.GuardTick(context.Background())
		f.sys.ActiveConnections = []string{f.uuid}
		f.n.GuardCheckin(context.Background(), netDevice, true)
		ended(t, f, protocol.NetworkReasonConnected)
		f.n.GuardCheckin(context.Background(), netDevice, true)
		if len(f.events) != 2 {
			t.Fatalf("events %v", f.events)
		}
	})
	t.Run("profile changed", func(t *testing.T) {
		f := open(t)
		changed := vpnBundle(1, autoconnect, func(g *bundle.NetworkWireGuard) { g.Peer.Endpoint = "vpn2.example.com:51820" })
		if res := f.apply(t, changed); res.Status != reconcile.Changed {
			t.Fatalf("%+v", res)
		}
		ended(t, f, protocol.NetworkReasonProfileChanged)
		if k := f.keyfile(t); !strings.Contains(k, "\nautoconnect=true\n") || !strings.Contains(k, "vpn2.example.com") {
			t.Fatalf("keyfile %q", k)
		}
	})
	t.Run("profile removed", func(t *testing.T) {
		f := open(t)
		f.apply(t, &bundle.Bundle{})
		ended(t, f, protocol.NetworkReasonProfileRemoved)
	})
}

// TestNetworkGuardProbeFailed (decision 62): a probe that fails too brings the same connections up again and emits
// nothing; the guard acts again only after three more failed check-ins and 60 minutes.
func TestNetworkGuardProbeFailed(t *testing.T) {
	for _, tc := range []struct {
		name  string
		steps []time.Duration // the time of each further failed check-in after the failed probe
	}{
		{"three failures after 60 minutes", []time.Duration{61 * time.Minute, 62 * time.Minute, 63 * time.Minute}},
		{"many failures, then 60 minutes", []time.Duration{time.Minute, 2 * time.Minute, 3 * time.Minute, 4 * time.Minute, 60 * time.Minute}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newGuardFixture(t, autoconnect)
			bundled := f.keyfile(t)
			f.trigger(t)
			f.n.GuardProbe(context.Background(), false)
			calls := f.sys.TakeCalls()
			if !slices.Contains(calls, "nmcli --wait 30 connection up uuid "+f.uuid) || hasCall(calls, "write "+netVPNKeyfile) || f.keyfile(t) != bundled {
				t.Fatalf("calls %v", calls)
			}
			if len(f.events) != 0 {
				t.Fatalf("events %v", f.events)
			}
			start := f.now
			for i, at := range tc.steps {
				f.now = start.Add(at)
				if probe := f.fail(t); probe != (i == len(tc.steps)-1) {
					t.Fatalf("failure %d at %v: probe %v", i+1, at, probe)
				}
			}
		})
	}
}

// TestNetworkGuardRestart (decision 62): an agent restarted during a hold keeps the stored hold end and emits nothing
// again.
func TestNetworkGuardRestart(t *testing.T) {
	f := newGuardFixture(t, autoconnect)
	f.trigger(t)
	f.n.GuardProbe(context.Background(), true)
	f.sys.TakeCalls()
	f.n = &reconcile.Network{Sys: f.sys, EncryptionKey: f.n.EncryptionKey, NewKey: f.n.NewKey}
	f.wire()
	f.now = f.now.Add(299 * time.Second)
	if res := f.apply(t, vpnBundle(1, autoconnect)); res.Status != reconcile.OK {
		t.Fatalf("%+v", res)
	}
	f.n.GuardTick(context.Background())
	if calls := f.sys.TakeCalls(); len(calls) != 0 {
		t.Fatalf("calls %v", calls)
	}
	f.now = f.now.Add(time.Second)
	f.n.GuardTick(context.Background())
	if !strings.Contains(f.keyfile(t), "\nautoconnect=true\n") || len(f.events) != 1 {
		t.Fatalf("keyfile %q events %v", f.keyfile(t), f.events)
	}
}

// TestNetworkGuardNoReactivation (decision 99 point 6): a reactivation pending when the guard takes the connection
// down is cleared, and one set while a series is open is cleared by the next pass; no pass brings the connection up.
func TestNetworkGuardNoReactivation(t *testing.T) {
	setPending := func(t *testing.T, f *guardFixture) {
		t.Helper()
		var rec map[string]any
		if err := json.Unmarshal(f.file(t, netRecord).Data, &rec); err != nil {
			t.Fatal(err)
		}
		r := rec["wireguard"].(map[string]any)[netWGID].(map[string]any)
		r["reactivate_not_before"], r["reactivate_left_down"] = "2026-01-01T00:00:00Z", true
		data, _ := json.Marshal(rec)
		f.sys.Files[netRecord].Data = data
	}
	f := newGuardFixture(t, autoconnect)
	setPending(t, f)
	f.trigger(t)
	f.n.GuardProbe(context.Background(), true)
	if strings.Contains(string(f.file(t, netRecord).Data), "reactivate") {
		t.Fatalf("pending reactivation kept: %s", f.file(t, netRecord).Data)
	}
	setPending(t, f)
	f.sys.TakeCalls()
	for i := 0; i < 3; i++ {
		f.apply(t, vpnBundle(1, autoconnect))
		f.now = f.now.Add(20 * time.Minute)
	}
	if calls := f.sys.TakeCalls(); hasCall(calls, "nmcli --wait") {
		t.Fatalf("calls %v", calls)
	}
	if strings.Contains(string(f.file(t, netRecord).Data), "reactivate") {
		t.Fatalf("pending reactivation kept: %s", f.file(t, netRecord).Data)
	}
}
