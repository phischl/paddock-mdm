package reconcile_test

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/phischl/paddock-mdm/agent/internal/reconcile"
	"github.com/phischl/paddock-mdm/agent/internal/reconcile/fakesys"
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
	at     []time.Time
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
	f.n.Events = &reconcile.Events{EmitAt: func(typ string, at time.Time, data any) {
		f.events = append(f.events, typ)
		f.data = append(f.data, data)
		f.at = append(f.at, at)
	}}
}

// restart replaces the reconciler by a new one on the same device, as a new agent process.
func (f *guardFixture) restart() {
	f.n = &reconcile.Network{Sys: f.sys, EncryptionKey: f.n.EncryptionKey, NewKey: f.n.NewKey}
	f.wire()
}

func (f *guardFixture) fail(t *testing.T) bool {
	t.Helper()
	return f.n.GuardCheckin(context.Background(), netDevice, false)
}

func (f *guardFixture) probe(reached bool) { f.n.GuardProbe(context.Background(), netDevice, reached) }
func (f *guardFixture) tick()              { f.n.GuardTick(context.Background(), netDevice) }

// trigger fails three check-ins and expects the guard to ask for the probe at the third.
func (f *guardFixture) trigger(t *testing.T) {
	t.Helper()
	for i := 1; i <= reconcile.GuardTrigger; i++ {
		if probe := f.fail(t); probe != (i == reconcile.GuardTrigger) {
			t.Fatalf("failure %d: probe %v", i, probe)
		}
	}
}

// open triggers the guard and lets the probe reach the server: a series with a hold for an autoconnect profile.
func (f *guardFixture) open(t *testing.T) {
	t.Helper()
	f.trigger(t)
	f.probe(true)
	f.sys.TakeCalls()
}

func (f *guardFixture) keyfile(t *testing.T) string { return string(f.file(t, netVPNKeyfile).Data) }

func (f *guardFixture) record(t *testing.T) string { return string(f.file(t, netRecord).Data) }

// editRecord changes the record as JSON.
func (f *guardFixture) editRecord(t *testing.T, edit func(rec map[string]any)) {
	t.Helper()
	var rec map[string]any
	if err := json.Unmarshal(f.file(t, netRecord).Data, &rec); err != nil {
		t.Fatal(err)
	}
	edit(rec)
	data, _ := json.Marshal(rec)
	f.sys.Files[netRecord].Data = data
}

func (f *guardFixture) upCalls(calls []string) int {
	n := 0
	for _, c := range calls {
		if c == "nmcli --wait 30 connection up uuid "+f.uuid {
			n++
		}
	}
	return n
}

func downs(calls []string, u string) int {
	n := 0
	for _, c := range calls {
		if c == "nmcli connection down uuid "+u {
			n++
		}
	}
	return n
}

func withoutRecordWrites(calls []string) []string {
	return slices.DeleteFunc(calls, func(c string) bool {
		return c == "write "+netRecord || c == "nmcli -t -f UUID connection show --active"
	})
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

// TestNetworkGuardHoldSeries (decisions 61 and 101 point 1): a probe that reached the server keeps an autoconnect
// profile's keyfile at autoconnect=false for 300 s; at the hold's end the keyfile is written as the bundle says,
// reloaded and, the connection not being active, brought up with an explicit up. The next rounds hold 900 s, 3600 s
// and 3600 s; the whole series emits one network.profile_disabled. A drift pass during a hold keeps the hold.
func TestNetworkGuardHoldSeries(t *testing.T) {
	f := newGuardFixture(t, autoconnect)
	bundled := f.keyfile(t)
	for round, hold := range []time.Duration{300 * time.Second, 900 * time.Second, 3600 * time.Second, 3600 * time.Second} {
		if !slices.Contains(f.sys.ActiveConnections, f.uuid) {
			t.Fatalf("round %d: the connection is not up before the trigger", round+1)
		}
		f.trigger(t)
		f.probe(true)
		calls := f.sys.TakeCalls()
		if !strings.Contains(f.keyfile(t), "\nautoconnect=false\n") || !slices.Contains(calls, "nmcli connection reload") {
			t.Fatalf("round %d: keyfile %q calls %v", round+1, f.keyfile(t), calls)
		}
		if f.upCalls(calls) != 0 || slices.Contains(f.sys.ActiveConnections, f.uuid) {
			t.Fatalf("round %d: the connection came back: %v", round+1, calls)
		}
		if res := f.apply(t, vpnBundle(1, autoconnect)); res.Status != reconcile.OK {
			t.Fatalf("round %d: drift pass during the hold %+v", round+1, res)
		}
		f.now = f.now.Add(hold - time.Second)
		f.tick()
		if calls := withoutRecordWrites(f.sys.TakeCalls()); len(calls) != 0 || !strings.Contains(f.keyfile(t), "\nautoconnect=false\n") {
			t.Fatalf("round %d: the hold ended early: %v", round+1, calls)
		}
		f.now = f.now.Add(time.Second)
		f.tick()
		calls = f.sys.TakeCalls()
		if f.keyfile(t) != bundled || !hasCall(calls, "write "+netVPNKeyfile) || !slices.Contains(calls, "nmcli connection reload") ||
			f.upCalls(calls) != 1 || slices.Index(calls, "nmcli connection reload") > slices.Index(calls, "nmcli --wait 30 connection up uuid "+f.uuid) {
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

// TestNetworkGuardNoAutoconnect (decisions 61 and 101 point 1): a profile without autoconnect gets no hold; its keyfile
// stays as it is and the agent never brings it up.
func TestNetworkGuardNoAutoconnect(t *testing.T) {
	f := newGuardFixture(t)
	bundled := f.keyfile(t)
	f.open(t)
	f.now = f.now.Add(2 * time.Hour)
	f.tick()
	f.apply(t, vpnBundle(1))
	if calls := f.sys.TakeCalls(); f.keyfile(t) != bundled || hasCall(calls, "write "+netVPNKeyfile) || hasCall(calls, "nmcli --wait") {
		t.Fatalf("calls %v", calls)
	}
	if len(f.data) != 1 || f.data[0].(protocol.NetworkProfileDisabled).HoldSeconds != 0 {
		t.Fatalf("events %+v", f.data)
	}
}

// TestNetworkGuardUserActivated (decision 101 point 1): a tick that sees the connection active during the hold saves
// user_activated; the user disconnects again; the hold's end rewrites and reloads the keyfile but runs no up. The next
// round starts with the flag cleared.
func TestNetworkGuardUserActivated(t *testing.T) {
	f := newGuardFixture(t, autoconnect)
	f.open(t)
	f.now = f.now.Add(time.Minute)
	f.sys.ActiveConnections = []string{f.uuid}
	f.tick()
	if !strings.Contains(f.record(t), `"user_activated":true`) {
		t.Fatalf("flag not saved: %s", f.record(t))
	}
	f.sys.ActiveConnections = nil
	f.now = f.now.Add(time.Minute)
	f.tick()
	f.now = f.now.Add(4 * time.Minute)
	f.tick()
	calls := f.sys.TakeCalls()
	if !strings.Contains(f.keyfile(t), "\nautoconnect=true\n") || !slices.Contains(calls, "nmcli connection reload") || f.upCalls(calls) != 0 {
		t.Fatalf("calls %v", calls)
	}
	f.sys.ActiveConnections = []string{f.uuid}
	f.open(t)
	if strings.Contains(f.record(t), "user_activated") {
		t.Fatalf("flag kept into the next round: %s", f.record(t))
	}
}

// TestNetworkGuardActivationTime (decision 101 point 1, second signal): NetworkManager's activation time after the
// hold's start, or after now, skips the up; one before it does not; a value that cannot be read decides nothing, so
// the flag alone decides.
func TestNetworkGuardActivationTime(t *testing.T) {
	start := time.Date(2026, 12, 16, 8, 0, 0, 0, time.UTC)
	unix := func(d time.Duration) string { return strconv.FormatInt(start.Add(d).Unix(), 10) }
	for _, tc := range []struct {
		name, stamp string
		flag, up    bool
	}{
		{"before the hold", unix(-time.Hour), false, true},
		{"during the hold", unix(time.Minute), false, false},
		{"in the future", unix(48 * time.Hour), false, false},
		{"unreadable", "fail", false, true},
		{"zero", "0", false, true},
		{"empty", "", false, true},
		{"unreadable with the flag", "fail", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newGuardFixture(t, autoconnect)
			f.open(t)
			f.sys.Timestamps = map[string]string{f.uuid: tc.stamp}
			if tc.flag {
				f.editRecord(t, func(rec map[string]any) {
					rec["guard"].(map[string]any)["series"].(map[string]any)[netWGID].(map[string]any)["user_activated"] = true
				})
			}
			f.now = f.now.Add(300 * time.Second)
			f.tick()
			if got := f.upCalls(f.sys.TakeCalls()) == 1; got != tc.up {
				t.Fatalf("up %v, want %v", got, tc.up)
			}
		})
	}
}

// TestNetworkGuardHoldEndUpFails (decision 101 point 1): a failed up at the hold's end leaves the pending state of
// decision 99 with reactivate_left_down; the apply pass 60 s later brings the connection up; until then the pass
// reports reactivate_failed.
func TestNetworkGuardHoldEndUpFails(t *testing.T) {
	f := newGuardFixture(t, autoconnect)
	f.open(t)
	f.sys.FailCmd = "nmcli --wait 30 connection up uuid " + f.uuid
	f.now = f.now.Add(300 * time.Second)
	f.tick()
	if rec := f.record(t); !strings.Contains(rec, `"reactivate_left_down":true`) || !strings.Contains(rec, `"reactivate_attempts":1`) {
		t.Fatalf("record %s", rec)
	}
	f.sys.FailCmd = ""
	f.sys.TakeCalls()
	f.now = f.now.Add(30 * time.Second)
	if res := f.apply(t, vpnBundle(1, autoconnect)); res.Status != reconcile.Error || !strings.Contains(res.Message, reconcile.MsgReactivateFailed) {
		t.Fatalf("%+v", res)
	}
	f.now = f.now.Add(30 * time.Second)
	if res := f.apply(t, vpnBundle(1, autoconnect)); res.Status != reconcile.Changed || f.upCalls(f.sys.TakeCalls()) != 1 {
		t.Fatalf("%+v", res)
	}
}

// TestNetworkGuardSeriesEnd (decision 61): a reached check-in while the connection is active ends the series with
// connected; a changed profile with profile_changed (its keyfile is written as the bundle says, also during a hold); a
// removed profile with profile_removed. Each emits one network.profile_enabled.
func TestNetworkGuardSeriesEnd(t *testing.T) {
	ended := func(t *testing.T, f *guardFixture, reason string) {
		t.Helper()
		if !slices.Equal(f.events, []string{protocol.EventNetworkProfileDisabled, protocol.EventNetworkProfileEnabled}) {
			t.Fatalf("events %v", f.events)
		}
		if e := f.data[1].(protocol.NetworkProfileEnabled); e.ProfileID != netWGID || e.Reason != reason {
			t.Fatalf("event %+v", e)
		}
		if strings.Contains(f.record(t), "series") {
			t.Fatalf("series kept: %s", f.record(t))
		}
	}
	t.Run("connected", func(t *testing.T) {
		f := newGuardFixture(t, autoconnect)
		f.open(t)
		f.n.GuardCheckin(context.Background(), netDevice, true)
		if len(f.events) != 1 {
			t.Fatalf("a series ended while the connection was down: %v", f.events)
		}
		f.now = f.now.Add(300 * time.Second)
		f.tick()
		f.n.GuardCheckin(context.Background(), netDevice, true)
		ended(t, f, protocol.NetworkReasonConnected)
		f.n.GuardCheckin(context.Background(), netDevice, true)
		if len(f.events) != 2 {
			t.Fatalf("events %v", f.events)
		}
	})
	t.Run("profile changed", func(t *testing.T) {
		f := newGuardFixture(t, autoconnect)
		f.open(t)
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
		f := newGuardFixture(t, autoconnect)
		f.open(t)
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
			f.probe(false)
			calls := f.sys.TakeCalls()
			if f.upCalls(calls) != 1 || hasCall(calls, "write "+netVPNKeyfile) || f.keyfile(t) != bundled {
				t.Fatalf("calls %v", calls)
			}
			if len(f.events) != 0 || strings.Contains(f.record(t), "probe_down") {
				t.Fatalf("events %v record %s", f.events, f.record(t))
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
	f.open(t)
	f.restart()
	f.now = f.now.Add(299 * time.Second)
	if res := f.apply(t, vpnBundle(1, autoconnect)); res.Status != reconcile.OK {
		t.Fatalf("%+v", res)
	}
	f.tick()
	if calls := withoutRecordWrites(f.sys.TakeCalls()); len(calls) != 0 {
		t.Fatalf("calls %v", calls)
	}
	f.now = f.now.Add(time.Second)
	f.tick()
	if !strings.Contains(f.keyfile(t), "\nautoconnect=true\n") || len(f.events) != 1 {
		t.Fatalf("keyfile %q events %v", f.keyfile(t), f.events)
	}
}

// TestNetworkGuardStopBeforeProbe (decision 101 point 2): the profiles are on disk before the first down (a save that
// fails takes nothing down); a new process treats its first check-in as the probe: reached starts the series with one
// event and leaves the connection down, not reached brings it up and stores the failed probe; a profile that is active
// again is dropped without a call.
func TestNetworkGuardStopBeforeProbe(t *testing.T) {
	t.Run("save fails", func(t *testing.T) {
		f := newGuardFixture(t)
		f.sys.FailWrite = netRecord
		for i := 0; i < reconcile.GuardTrigger; i++ {
			if f.fail(t) {
				t.Fatal("probe asked for without the saved list")
			}
		}
		if downs(f.sys.TakeCalls(), f.uuid) != 0 {
			t.Fatal("a connection was taken down without the saved list")
		}
	})
	stopped := func(t *testing.T) *guardFixture {
		f := newGuardFixture(t, autoconnect)
		f.trigger(t)
		if !strings.Contains(f.record(t), `"probe_down":["`+netWGID+`"]`) {
			t.Fatalf("record %s", f.record(t))
		}
		f.restart()
		f.sys.TakeCalls()
		return f
	}
	t.Run("reached", func(t *testing.T) {
		f := stopped(t)
		if f.n.GuardCheckin(context.Background(), netDevice, true) {
			t.Fatal("asked for another probe")
		}
		calls := f.sys.TakeCalls()
		if !slices.Equal(f.events, []string{protocol.EventNetworkProfileDisabled}) || f.upCalls(calls) != 0 ||
			!strings.Contains(f.keyfile(t), "\nautoconnect=false\n") || strings.Contains(f.record(t), "probe_down") {
			t.Fatalf("events %v calls %v record %s", f.events, calls, f.record(t))
		}
	})
	t.Run("not reached", func(t *testing.T) {
		f := stopped(t)
		f.fail(t)
		rec := f.record(t)
		if f.upCalls(f.sys.TakeCalls()) != 1 || len(f.events) != 0 || !strings.Contains(rec, "probe_failed_at") || strings.Contains(rec, "probe_down") {
			t.Fatalf("events %v record %s", f.events, rec)
		}
	})
	t.Run("active again", func(t *testing.T) {
		f := stopped(t)
		f.sys.ActiveConnections = []string{f.uuid}
		f.n.GuardCheckin(context.Background(), netDevice, true)
		calls := f.sys.TakeCalls()
		if len(f.events) != 0 || f.upCalls(calls) != 0 || downs(calls, f.uuid) != 0 || strings.Contains(f.record(t), "probe_down") ||
			strings.Contains(f.record(t), "series") {
			t.Fatalf("events %v calls %v record %s", f.events, calls, f.record(t))
		}
	})
}

// TestNetworkGuardSaveBeforeEvent (decision 101 point 4): a failing save when a series starts emits nothing and
// writes no keyfile; the next check-in tries again. A pending event found in the record is emitted once with its
// stored time.
func TestNetworkGuardSaveBeforeEvent(t *testing.T) {
	t.Run("save fails", func(t *testing.T) {
		f := newGuardFixture(t, autoconnect)
		bundled := f.keyfile(t)
		f.trigger(t)
		f.sys.FailWrite = netRecord
		f.probe(true)
		if len(f.events) != 0 || f.keyfile(t) != bundled {
			t.Fatalf("events %v keyfile %q", f.events, f.keyfile(t))
		}
		f.sys.FailWrite = ""
		f.n.GuardCheckin(context.Background(), netDevice, true)
		if !slices.Equal(f.events, []string{protocol.EventNetworkProfileDisabled}) || !strings.Contains(f.keyfile(t), "\nautoconnect=false\n") {
			t.Fatalf("events %v keyfile %q", f.events, f.keyfile(t))
		}
	})
	changed := time.Date(2026, 12, 16, 7, 0, 0, 0, time.UTC)
	for _, tc := range []struct{ pending, want string }{
		{"disabled", protocol.EventNetworkProfileDisabled},
		{"enabled:connected", protocol.EventNetworkProfileEnabled},
	} {
		t.Run(tc.pending, func(t *testing.T) {
			f := newGuardFixture(t, autoconnect)
			f.editRecord(t, func(rec map[string]any) {
				rec["guard"] = map[string]any{"series": map[string]any{netWGID: map[string]any{"round": 1, "autoconnect": true,
					"bundle_sha256": "x", "pending_event": tc.pending, "pending_event_at": changed.Format(time.RFC3339)}}}
			})
			f.restart()
			f.tick()
			f.tick()
			if !slices.Equal(f.events, []string{tc.want}) || !f.at[0].Equal(changed) {
				t.Fatalf("events %v at %v", f.events, f.at)
			}
			rec := f.record(t)
			if strings.Contains(rec, "pending_event") || (tc.want == protocol.EventNetworkProfileEnabled) == strings.Contains(rec, "series") {
				t.Fatalf("record %s", rec)
			}
		})
	}
}

// TestNetworkGuardClockSteps (decision 101 point 3): a hold end 2 h ahead in round 1 is due at once; a failed probe in
// the future does not delay the next trigger; a reactivation 1 h ahead is due.
func TestNetworkGuardClockSteps(t *testing.T) {
	t.Run("hold", func(t *testing.T) {
		f := newGuardFixture(t, autoconnect)
		f.open(t)
		f.editRecord(t, func(rec map[string]any) {
			rec["guard"].(map[string]any)["series"].(map[string]any)[netWGID].(map[string]any)["hold_until"] = f.now.Add(2 * time.Hour).Format(time.RFC3339)
		})
		f.tick()
		if !strings.Contains(f.keyfile(t), "\nautoconnect=true\n") || f.upCalls(f.sys.TakeCalls()) != 1 {
			t.Fatal("the far hold did not end at once")
		}
	})
	t.Run("failed probe", func(t *testing.T) {
		f := newGuardFixture(t)
		f.editRecord(t, func(rec map[string]any) {
			rec["guard"] = map[string]any{"probe_failed_at": f.now.Add(5 * time.Hour).Format(time.RFC3339)}
		})
		f.trigger(t)
	})
	t.Run("reactivation", func(t *testing.T) {
		f := newGuardFixture(t)
		f.editRecord(t, func(rec map[string]any) {
			r := rec["wireguard"].(map[string]any)[netWGID].(map[string]any)
			r["reactivate_not_before"], r["reactivate_attempts"] = f.now.Add(time.Hour).Format(time.RFC3339), 1
		})
		f.apply(t, vpnBundle(1))
		if f.upCalls(f.sys.TakeCalls()) != 1 {
			t.Fatal("the far reactivation was not due")
		}
	})
}

// TestNetworkGuardNoReactivation (decision 99 point 6 as narrowed by decision 101 point 1): a reactivation pending when
// the guard takes the connection down is cleared, and one set during the running hold is cleared by the next pass;
// no pass during the hold brings the connection up.
func TestNetworkGuardNoReactivation(t *testing.T) {
	setPending := func(t *testing.T, f *guardFixture) {
		t.Helper()
		f.editRecord(t, func(rec map[string]any) {
			r := rec["wireguard"].(map[string]any)[netWGID].(map[string]any)
			r["reactivate_not_before"], r["reactivate_left_down"] = "2026-01-01T00:00:00Z", true
		})
	}
	f := newGuardFixture(t, autoconnect)
	setPending(t, f)
	f.trigger(t)
	f.probe(true)
	if strings.Contains(f.record(t), "reactivate") {
		t.Fatalf("pending reactivation kept: %s", f.record(t))
	}
	setPending(t, f)
	f.sys.TakeCalls()
	for i := 0; i < 3; i++ {
		f.apply(t, vpnBundle(1, autoconnect))
		f.now = f.now.Add(time.Minute)
	}
	if calls := f.sys.TakeCalls(); hasCall(calls, "nmcli --wait") {
		t.Fatalf("calls %v", calls)
	}
	if strings.Contains(f.record(t), "reactivate") {
		t.Fatalf("pending reactivation kept: %s", f.record(t))
	}
}

// TestNetworkGuardHoldEndRecovers (review 4 medium 1): the save that ends a hold keeps the up due; a failed reload, a
// failed read of the active connections, or a stop before the up repeat it at a later tick until it runs once.
func TestNetworkGuardHoldEndRecovers(t *testing.T) {
	for _, tc := range []struct {
		name, fail string
		restart    bool
	}{
		{"reload fails", "nmcli connection reload", false},
		{"active list fails, then restart", "nmcli -t -f UUID connection show --active", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newGuardFixture(t, autoconnect)
			f.open(t)
			f.sys.FailCmd = tc.fail
			f.now = f.now.Add(300 * time.Second)
			f.tick()
			if f.upCalls(f.sys.TakeCalls()) != 0 || !strings.Contains(f.record(t), `"up_due":true`) {
				t.Fatalf("record %s", f.record(t))
			}
			f.sys.FailCmd = ""
			if tc.restart {
				f.restart()
			}
			ups := 0
			for i := 0; i < 5; i++ {
				f.now = f.now.Add(30 * time.Second)
				f.tick()
				ups += f.upCalls(f.sys.TakeCalls())
			}
			if ups != 1 || strings.Contains(f.record(t), "up_due") || !strings.Contains(f.keyfile(t), "\nautoconnect=true\n") {
				t.Fatalf("%d ups, record %s", ups, f.record(t))
			}
		})
	}
}

// TestNetworkGuardProbeDownOtherBoot (review 4 low 3): connections taken down for a probe in an earlier boot are not
// brought up by the first failed check-in of a new boot; the list is dropped without a call and without an event.
func TestNetworkGuardProbeDownOtherBoot(t *testing.T) {
	f := newGuardFixture(t, autoconnect)
	f.sys.Files[reconcile.BootIDPath] = &fakesys.File{Data: []byte("boot-a\n"), Mode: 0o444}
	f.trigger(t)
	if !strings.Contains(f.record(t), `"probe_down_boot":"boot-a"`) {
		t.Fatalf("record %s", f.record(t))
	}
	f.restart()
	f.sys.Files[reconcile.BootIDPath] = &fakesys.File{Data: []byte("boot-b\n"), Mode: 0o444}
	f.sys.TakeCalls()
	f.fail(t)
	calls := f.sys.TakeCalls()
	if f.upCalls(calls) != 0 || len(f.events) != 0 || strings.Contains(f.record(t), "probe_down") || strings.Contains(f.record(t), "probe_failed_at") {
		t.Fatalf("calls %v events %v record %s", calls, f.events, f.record(t))
	}
}

// TestNetworkGuardUserActivatedWhileUpDue (fix round 4): while a hold's up waits (up_due after a failed reload), a tick
// that sees the connection active saves user_activated; the user disconnects again; with an unreadable activation time
// no up follows when the reload works again.
func TestNetworkGuardUserActivatedWhileUpDue(t *testing.T) {
	f := newGuardFixture(t, autoconnect)
	f.open(t)
	f.sys.Timestamps = map[string]string{f.uuid: "fail"}
	f.sys.FailCmd = "nmcli connection reload"
	f.now = f.now.Add(300 * time.Second)
	f.tick()
	f.sys.ActiveConnections = []string{f.uuid}
	f.now = f.now.Add(30 * time.Second)
	f.tick()
	if !strings.Contains(f.record(t), `"user_activated":true`) {
		t.Fatalf("flag not saved while the up was due: %s", f.record(t))
	}
	f.sys.ActiveConnections = nil
	f.sys.FailCmd = ""
	f.sys.TakeCalls()
	for i := 0; i < 3; i++ {
		f.now = f.now.Add(30 * time.Second)
		f.tick()
	}
	if calls := f.sys.TakeCalls(); f.upCalls(calls) != 0 || strings.Contains(f.record(t), "up_due") {
		t.Fatalf("calls %v record %s", calls, f.record(t))
	}
}
