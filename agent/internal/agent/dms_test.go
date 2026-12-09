package agent

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/phischl/paddock-mdm/agent/internal/fsutil"
	"github.com/phischl/paddock-mdm/agent/internal/testgw"
	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/pkg/command"
	"github.com/phischl/paddock-mdm/pkg/protocol"
)

// dmsWorld is an agent with a 10-day switch warning 3 and 1 days before, a stored self-lock token and a clock of
// uptime the test advances.
type dmsWorld struct {
	a        *Agent
	g        *testgw.Gateway
	uptime   time.Duration
	boot     string
	notified []string
	elapsed  []time.Duration // what SelfLock was called with
}

func newDMSWorld(t *testing.T, enabled bool) *dmsWorld {
	t.Helper()
	w := &dmsWorld{g: testgw.New(t), boot: "boot-1"}
	w.a = newAgent(t, w.g)
	w.a.d.Uptime = func() (time.Duration, string, error) { return w.uptime, w.boot, nil }
	w.a.d.Notify = func(_ context.Context, msg string) { w.notified = append(w.notified, msg) }
	w.a.d.SelfLock = func(_ context.Context, env []byte, elapsed time.Duration) (string, error) {
		if string(env) != "self-lock-token" {
			t.Errorf("self-lock with %q", env)
		}
		w.elapsed = append(w.elapsed, elapsed)
		return "", nil
	}
	w.a.current = &bundle.Bundle{Keys: &bundle.Keys{TimeTicket: testgw.TicketKeys()},
		DMS: &bundle.DMS{Enabled: enabled, PeriodDays: 10, WarnDays: []int{3, 1}}}
	if err := fsutil.WriteFile(w.a.d.Layout.Join(selfLockFile), []byte("self-lock-token"), 0o600, 0o700); err != nil {
		t.Fatal(err)
	}
	return w
}

// advance moves the uptime on in steps of DMSTick, ticking each.
func (w *dmsWorld) advance(d time.Duration) {
	for end := w.uptime + d; w.uptime < end; {
		w.uptime += min(time.Hour, end-w.uptime)
		w.a.tickDMS(context.Background())
	}
}

func (w *dmsWorld) issue(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(w.a.d.Layout.Join(dmsIssueFile))
	if os.IsNotExist(err) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// TestDMSWarnsThenLocks (plan M4c decision 16, gate R6 at the unit level): the device warns at the lead times and
// hands the stored self-lock over only after the period of uptime, once; a fresh time ticket resets the count and the
// warnings; a reboot adds the new boot's uptime.
func TestDMSWarnsThenLocks(t *testing.T) {
	w := newDMSWorld(t, true)
	day := 24 * time.Hour
	w.advance(7*day - time.Hour)
	if len(w.notified) != 0 || w.issue(t) != "" {
		t.Fatalf("warned before the lead time: %v", w.notified)
	}
	w.advance(time.Hour)
	if len(w.notified) != 1 || !strings.Contains(w.issue(t), "locks itself in 3 days") {
		t.Fatalf("first warning: %v / %q", w.notified, w.issue(t))
	}
	// A wall-clock jump changes nothing: only the uptime counts.
	w.a.d.Now = func() time.Time { return time.Now().Add(400 * day) }
	w.advance(2 * day)
	if len(w.notified) != 2 || len(w.elapsed) != 0 {
		t.Fatalf("second warning: %v, self-locks %v", w.notified, w.elapsed)
	}
	// A reboot: the new boot's uptime counts on.
	w.boot, w.uptime = "boot-2", 0
	w.advance(day - time.Hour)
	if len(w.elapsed) != 0 {
		t.Fatalf("self-lock before the period: %v", w.elapsed)
	}
	w.advance(time.Hour)
	if len(w.elapsed) != 1 || w.elapsed[0] < 10*day {
		t.Fatalf("self-lock %v", w.elapsed)
	}
	w.advance(2 * day)
	if len(w.elapsed) != 1 {
		t.Fatalf("self-lock handed over again: %v", w.elapsed)
	}

	// A fresh ticket resets the count and removes the warning; an older one changes nothing.
	at := time.Now().UTC().Truncate(time.Second)
	if !w.a.acceptTicket(testgw.SignedTicket(t, at)) {
		t.Fatal("fresh ticket not accepted")
	}
	if st := w.a.loadDMS(); st.Elapsed != 0 || len(st.Warned) != 0 || st.Triggered || w.issue(t) != "" {
		t.Fatalf("after a ticket: %+v, issue %q", st, w.issue(t))
	}
	w.advance(8 * day)
	if w.a.acceptTicket(testgw.SignedTicket(t, at.Add(-time.Hour))) {
		t.Fatal("older ticket accepted")
	}
	if st := w.a.loadDMS(); st.Elapsed != 8*day {
		t.Fatalf("an older ticket reset the count: %+v", st)
	}

	// The count starts at the ticket, not at the tick before it.
	w.uptime += 30 * time.Second
	w.a.acceptTicket(testgw.SignedTicket(t, at.Add(time.Hour)))
	w.uptime += 30 * time.Second
	w.a.tickDMS(context.Background())
	if st := w.a.loadDMS(); st.Elapsed != 30*time.Second {
		t.Fatalf("counted from the tick before the ticket: %+v", st)
	}
}

// refusedReasons are the reasons of the spooled revocation.refused events.
func (w *dmsWorld) refusedReasons(t *testing.T) []string {
	t.Helper()
	pending, err := w.a.d.Spool.Pending()
	if err != nil {
		t.Fatal(err)
	}
	var reasons []string
	for _, e := range pending {
		if e.Type != protocol.EventRevocationRefused {
			continue
		}
		var data struct {
			Reason string `json:"reason"`
		}
		if err := json.Unmarshal(e.Data, &data); err != nil {
			t.Fatal(err)
		}
		reasons = append(reasons, data.Reason)
	}
	return reasons
}

// TestDMSPeriodEndsWithoutToken (PDK-1146): when the period ends with the switch still on in the applied bundle but
// the self-lock token deleted (disarmed), nothing is handed over, so the state does not claim the switch triggered;
// the missing token is reported once per silence, not on every tick, and again after a fresh ticket.
func TestDMSPeriodEndsWithoutToken(t *testing.T) {
	w := newDMSWorld(t, true)
	day := 24 * time.Hour
	if err := os.Remove(w.a.d.Layout.Join(selfLockFile)); err != nil {
		t.Fatal(err)
	}
	w.advance(12 * day)
	st := w.a.loadDMS()
	if st.Triggered || len(w.elapsed) != 0 || len(w.notified) != 0 {
		t.Fatalf("without a token: state %+v, self-locks %v, warnings %v", st, w.elapsed, w.notified)
	}
	if r := w.refusedReasons(t); len(r) != 1 || r[0] != "no_self_lock_token" {
		t.Fatalf("reported %v, want no_self_lock_token once", r)
	}

	if !w.a.acceptTicket(testgw.SignedTicket(t, time.Now().UTC().Truncate(time.Second))) {
		t.Fatal("fresh ticket not accepted")
	}
	w.advance(12 * day)
	if r := w.refusedReasons(t); len(r) != 2 || w.a.loadDMS().Triggered || len(w.elapsed) != 0 {
		t.Fatalf("second silence: reported %v, state %+v, self-locks %v", r, w.a.loadDMS(), w.elapsed)
	}
}

// TestDMSTokenStoredAfterThePeriod (PDK-1146): a token that becomes readable again after the period ended without a
// newer ticket is handed over on the next tick, as for a device that never lost it; the old false Triggered flag
// blocked that until the next ticket. The missing token is not reported a second time.
func TestDMSTokenStoredAfterThePeriod(t *testing.T) {
	w := newDMSWorld(t, true)
	day := 24 * time.Hour
	if err := os.Remove(w.a.d.Layout.Join(selfLockFile)); err != nil {
		t.Fatal(err)
	}
	w.advance(12 * day)
	if len(w.elapsed) != 0 {
		t.Fatalf("handed over without a token: %v", w.elapsed)
	}
	if err := fsutil.WriteFile(w.a.d.Layout.Join(selfLockFile), []byte("self-lock-token"), 0o600, 0o700); err != nil {
		t.Fatal(err)
	}
	w.advance(DMSTick)
	st := w.a.loadDMS()
	if len(w.elapsed) != 1 || w.elapsed[0] < 10*day || !st.Triggered {
		t.Fatalf("token stored again: self-locks %v, state %+v", w.elapsed, st)
	}
	w.advance(day)
	if r := w.refusedReasons(t); len(w.elapsed) != 1 || len(r) != 1 {
		t.Fatalf("after the hand-over: self-locks %v, reported %v", w.elapsed, r)
	}
}

// TestDMSPeriodEndsWithToken (PDK-1146): with the token stored the period's end still hands it over once, marks the
// switch triggered and reports no missing token.
func TestDMSPeriodEndsWithToken(t *testing.T) {
	w := newDMSWorld(t, true)
	w.advance(12 * 24 * time.Hour)
	if st := w.a.loadDMS(); !st.Triggered || st.NoTokenReported || len(w.elapsed) != 1 || len(w.refusedReasons(t)) != 0 {
		t.Fatalf("with a token: state %+v, self-locks %v, refused %v", st, w.elapsed, w.refusedReasons(t))
	}
}

// TestDMSOff: with the switch off nothing happens, however long the device is silent; delete_self_lock removes the
// stored token.
func TestDMSOff(t *testing.T) {
	w := newDMSWorld(t, false)
	w.advance(30 * 24 * time.Hour)
	if len(w.notified) != 0 || len(w.elapsed) != 0 || w.issue(t) != "" {
		t.Fatalf("switch off: warnings %v, self-locks %v", w.notified, w.elapsed)
	}
	status, _ := w.a.deleteSelfLock(context.Background(), &command.Command{Type: command.TypeDeleteSelfLock})
	if _, err := os.Stat(w.a.d.Layout.Join(selfLockFile)); status != protocol.CommandSucceeded || !os.IsNotExist(err) {
		t.Fatalf("delete_self_lock: %s, %v", status, err)
	}
}

// TestDMSDeleteSelfLockDropsWarnings (plan M5a step 0b): delete_self_lock removes the warnings at once, while the
// applied bundle still has the switch on, and no warning follows until the token is back.
func TestDMSDeleteSelfLockDropsWarnings(t *testing.T) {
	w := newDMSWorld(t, true)
	day := 24 * time.Hour
	w.advance(7 * day)
	if len(w.notified) != 1 || w.issue(t) == "" {
		t.Fatalf("first warning: %v / %q", w.notified, w.issue(t))
	}
	status, _ := w.a.deleteSelfLock(context.Background(), &command.Command{Type: command.TypeDeleteSelfLock})
	if status != protocol.CommandSucceeded || w.issue(t) != "" || len(w.a.loadDMS().Warned) != 0 {
		t.Fatalf("delete_self_lock: %s, issue %q, state %+v", status, w.issue(t), w.a.loadDMS())
	}
	w.advance(2*day + time.Hour)
	if len(w.notified) != 1 || w.issue(t) != "" || len(w.elapsed) != 0 {
		t.Fatalf("after delete_self_lock: warnings %v, issue %q, self-locks %v", w.notified, w.issue(t), w.elapsed)
	}
}

// TestNotifySessionsByUID (PDK-994): the warning addresses each user's session by UID, because systemd splits
// --machine at the first "@" and a UPN user name would leave an invalid machine name; a user with two sessions is
// notified once, and a greeter not at all.
func TestNotifySessionsByUID(t *testing.T) {
	loginctl := func(_ context.Context, args ...string) (string, int, error) {
		if args[0] == "list-sessions" {
			return "1 811622788 dave@acme.test seat0 tty2\n2 811622788 dave@acme.test - pts/0\nc1 60578 gdm-greeter seat0 tty1\n", 0, nil
		}
		return "Id=1\nName=dave@acme.test\nUser=811622788\nClass=user\n\n" +
			"Id=2\nName=dave@acme.test\nUser=811622788\nClass=user\n\n" +
			"Id=c1\nName=gdm-greeter\nUser=60578\nClass=greeter\n", 0, nil
	}
	var calls [][]string
	notifySessions(context.Background(), loginctl, func(_ context.Context, args ...string) error {
		calls = append(calls, args)
		return nil
	}, "locks in 1 day")
	if len(calls) != 1 || calls[0][0] != "systemd-run" || calls[0][1] != "--machine=811622788@.host" || calls[0][2] != "--user" {
		t.Fatalf("calls %q, want one systemd-run --machine=811622788@.host --user", calls)
	}
}

// TestOffboardedDeviceDisarmsBeforeRefusedUninstall (plan M17 amendment n, PDK-1016): a device of a deleted
// organization receives the disarm first and then the uninstall, and no time ticket ever again. With the switch armed
// and the uninstall refused (a revocation handed over less than revocationWindow ago), the disarm still removes the
// self-lock token, so the device keeps working and never locks itself, however long it stays silent.
func TestOffboardedDeviceDisarmsBeforeRefusedUninstall(t *testing.T) {
	w := newDMSWorld(t, true)
	ctx := context.Background()
	day := 24 * time.Hour
	w.advance(5 * day)
	w.a.st.HandedRevocations = map[string]time.Time{"h": w.a.d.Now().Add(-time.Hour)}
	if status, result := w.a.deleteSelfLock(ctx, &command.Command{Type: command.TypeDeleteSelfLock}); status != protocol.CommandSucceeded ||
		result["deleted"] != true {
		t.Fatalf("delete_self_lock: %s %v", status, result)
	}
	if status, result := w.a.uninstallCommand(ctx, uninstallCmd(`{"mode":"leave"}`)); status != protocol.CommandFailed ||
		result["reason"] != "revocation_pending" {
		t.Fatalf("uninstall: %s %v, want refused with revocation_pending", status, result)
	}
	w.advance(60 * day)
	if len(w.elapsed) != 0 {
		t.Fatalf("the disarmed device locked itself: %v", w.elapsed)
	}
	if _, err := os.Stat(w.a.d.Layout.Join(selfLockFile)); !os.IsNotExist(err) {
		t.Fatalf("self-lock token after the disarm: %v", err)
	}
}
