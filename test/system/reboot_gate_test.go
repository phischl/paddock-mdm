package system

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// rebootUser is the account of TestRebootGates whose graphical session is signed in throughout: a local account named
// like a UPN, in Himmelblau's idmap range, as dmsWarnedUser.
var rebootUser = ssUser{name: "reboot-user@" + ssDomain, uid: 208074}

const (
	// rebootDeadlineDays is the deadline of the gate's policy; the gate backdates pending_since by rebootBackdate, so
	// the deadline has passed by a day.
	rebootDeadlineDays = 7
	rebootBackdate     = (rebootDeadlineDays + 1) * 24 * time.Hour
	// rebootDeferralHours is the policy's postponement; one deferral moves the restart past the 30-minute window to
	// the window's next opening a day later.
	rebootDeferralHours = 1
	// rebootSteady is how long the boot ID must stay the same after a warning that announces a restart 15 minutes
	// later (plan M20 §8 resume case).
	rebootSteady = 5 * time.Minute
	// rebootRestartWait bounds the wait for the agent's own restart after the 15-minute warning: the warning's 15
	// minutes, the agent's one-minute tick and a margin.
	rebootRestartWait = 25 * time.Minute
	// rebootFinalWarning is the time between the 15-minute warning and the earliest restart (plan M20 decision 8).
	rebootFinalWarning = 15 * time.Minute
	// rebootInhibitUnit runs the gate's block inhibitor.
	rebootInhibitUnit = "paddock-gate-inhibit"
)

// rebootPolicyBody is the gate's reboot policy for the device's group: notices from the first day, the deadline
// rebootDeadlineDays, three deferrals of rebootDeferralHours.
func rebootPolicyBody(mode string) map[string]any {
	return map[string]any{"mode": mode, "notify_after_days": 0, "deadline_days": rebootDeadlineDays, "max_deferrals": 3,
		"deferral_hours": rebootDeferralHours}
}

// deviceReboot is the restart status of GET /devices/{id} (plan M20 decision 18).
type deviceReboot struct {
	PendingSince  *time.Time `json:"reboot_pending_since"`
	DueAt         *time.Time `json:"reboot_due_at"`
	DeferralsUsed *int       `json:"reboot_deferrals_used"`
}

// rebootView is GET /v1/reboot of the self-service socket (plan M20 §6.3).
type rebootView struct {
	State         string     `json:"state"`
	DueAt         *time.Time `json:"due_at"`
	DeferralsUsed int        `json:"deferrals_used"`
	MaxDeferrals  int        `json:"max_deferrals"`
	CanDefer      bool       `json:"can_defer"`
}

// rebootGate is one VM's run of TestRebootGates.
type rebootGate struct {
	d *Device
	// policy is the reboot policy path of the device's group, window its maintenance window path.
	policy, window string
}

// TestRebootGates is the system gate of plan M20 §8 (ADR 0058) on each VM, with rebootUser's graphical session (GDM
// automatic login) signed in throughout. Time is never scaled: the gate stops paddockd, backdates times in reboot.json
// and starts it again; nothing else on the device is changed for the test. The cases run in order on one enrolled
// device, each asserting the boot ID and the audit trail:
//   - notice: mode notify and the restart flag → one notice reaches the session; no restart.
//   - outside the window: mode enforce, deadline passed, the window opens in six hours → one 24-hour warning, due at
//     the opening, no restart; a deferral over the socket by the session's user moves it a day (device.reboot_deferred).
//   - resume: a pending restart without any warning shown, then the deadline passed inside an open window → exactly
//     one warning (the 15-minute one) at once, the boot ID unchanged for 5 minutes, then the agent restarts the VM
//     with the session signed in; device.reboot_performed arrives after the restart.
//   - inhibitor: a real block inhibitor (systemd-inhibit --what=shutdown --mode=block) holds the restart off; with
//     inhibited_since backdated by 24 hours the agent gives up (device.reboot_failed, reason inhibited), no restart.
func TestRebootGates(t *testing.T) {
	forEachVM(t, func(t *testing.T, s *Stack, vm *VM) {
		vm.Fresh()
		// The account exists before enrollment, while no Himmelblau answers its name (PDK-983).
		vm.MustRootIn([]byte(ssUserScript), "bash -s -- "+shellQuote(rebootUser.name)+" "+strconv.Itoa(rebootUser.uid))
		d := Install(t, s, vm, debDir(s))
		g := &rebootGate{d: d, policy: "/api/v1/device-groups/" + d.Group + "/reboot-policy",
			window: "/api/v1/device-groups/" + d.Group + "/maintenance-window"}
		s.DeleteOnCleanup(t, g.policy)
		s.DeleteOnCleanup(t, g.window)
		t.Cleanup(func() {
			_, _ = vm.SSH(context.Background(), nil, "sudo rm -f "+rebootFlag+"; sudo systemctl stop "+
				rebootInhibitUnit+" 2>/dev/null; sudo systemctl start paddock-supervisor")
		})
		t.Logf("%s: graphical session of %s: %+v", vm.Name, rebootUser.name, d.Autologin(t, rebootUser.name))
		g.startMonitor(t)

		for _, c := range []struct {
			name string
			run  func(t *testing.T)
		}{
			{"notice", g.notice}, {"outside the window", g.outsideWindow}, {"resume", g.resume}, {"inhibitor", g.inhibitor},
		} {
			if !t.Run(c.name, func(t *testing.T) { vm.Bind(t); c.run(t) }) {
				return
			}
		}
	})
}

// startMonitor records the Notify calls in rebootUser's session (ssNotifyMonitor) and waits until it is connected.
func (g *rebootGate) startMonitor(t *testing.T) {
	t.Helper()
	ssNotifyMonitor(g.d, &rebootUser)
	Until(t, g.d.Name+": D-Bus monitor in the session of "+rebootUser.name, time.Minute, 2*time.Second, nil, func() bool {
		return g.notifyLog() != ""
	})
}

// notifyLog is the monitor's log so far.
func (g *rebootGate) notifyLog() string {
	return g.d.MustRoot(`h=$(getent passwd ` + strconv.Itoa(rebootUser.uid) + ` | cut -d: -f6); cat "$h/` + ssNotifyLog +
		`" 2>/dev/null || true`)
}

// waitNotifications waits until the session received want notifications with one of summaries and fails when it
// received more.
func (g *rebootGate) waitNotifications(t *testing.T, what string, summaries []string, want int) {
	t.Helper()
	n := 0
	Until(t, g.d.Name+": "+what+" in the session", 4*time.Minute, 10*time.Second, nil, func() bool {
		n = notificationCount(g.notifyLog(), summaries)
		return n >= want
	})
	if n != want {
		t.Fatalf("%s: %d notifications %q, want %d:\n%s", g.d.Name, n, summaries[0], want, g.notifyLog())
	}
}

// requireNotifications fails unless the session received exactly want notifications with one of summaries.
func (g *rebootGate) requireNotifications(t *testing.T, summaries []string, want int) {
	t.Helper()
	if n := notificationCount(g.notifyLog(), summaries); n != want {
		t.Fatalf("%s: %d notifications %q, want %d:\n%s", g.d.Name, n, summaries[0], want, g.notifyLog())
	}
}

// requireSession fails unless rebootUser's graphical session is active.
func (g *rebootGate) requireSession(t *testing.T) {
	t.Helper()
	if !slices.ContainsFunc(g.d.UserSessions(rebootUser.name), graphicalActive) {
		t.Fatalf("%s: no active graphical session of %s: %+v", g.d.Name, rebootUser.name, g.d.Sessions())
	}
}

func graphicalActive(s Session) bool {
	return (s.Type == "wayland" || s.Type == "x11") && s.State == "active"
}

// apply makes the changes of change and waits until the device applied the bundle compiled for them.
func (g *rebootGate) apply(t *testing.T, what string, change func()) {
	t.Helper()
	d := g.d
	before := d.bundleVersion()
	change()
	var version float64
	Until(t, d.Name+": bundle compiled for "+what, 2*time.Minute, 2*time.Second, nil, func() bool {
		version = d.bundleVersion()
		return version > before
	})
	d.WaitEvent(t, "device.bundle_applied", 6*time.Minute, func(p map[string]any) bool {
		v, _ := p["bundle_version"].(float64)
		return v >= version
	})
}

// setPolicy puts the group's reboot policy and asserts its audit event.
func (g *rebootGate) setPolicy(t *testing.T, mode string) {
	t.Helper()
	g.d.s.Call(t, http.MethodPut, g.policy, rebootPolicyBody(mode), http.StatusOK)
	g.groupEvent(t, "device_group.reboot_policy_changed", func(p map[string]any) bool { return p["mode"] == mode })
}

// groupEvent fails unless an audit event of code for the device's group satisfies match within a minute. The audit
// writer stores events asynchronously, so the event is not readable in the same instant the PUT returns.
func (g *rebootGate) groupEvent(t *testing.T, code string, match func(map[string]any) bool) {
	t.Helper()
	Until(t, fmt.Sprintf("%s: %s event for group %s", g.d.Name, code, g.d.Group), time.Minute, 2*time.Second, nil,
		func() bool {
			for _, e := range g.d.s.Events(t, code, g.d.Group) {
				if e.Outcome == "success" && match(e.Params) {
					return true
				}
			}
			return false
		})
}

// noDeviceEvents fails when the device has an audit event of one of codes.
func (g *rebootGate) noDeviceEvents(t *testing.T, codes ...string) {
	t.Helper()
	for _, code := range codes {
		if evs := g.d.s.Events(t, code, g.d.ID); len(evs) > 0 {
			t.Fatalf("%s: unexpected %s: %+v", g.d.Name, code, evs)
		}
	}
}

// state reads reboot.json; ok is false while it does not exist.
func (g *rebootGate) state(t *testing.T) (st rebootState, raw string, ok bool) {
	t.Helper()
	raw = g.d.MustRoot("cat " + rebootStatePath + " 2>/dev/null || true")
	if raw == "" {
		return st, "", false
	}
	if err := json.Unmarshal([]byte(raw), &st); err != nil {
		t.Fatalf("reboot.json %q: %v", raw, err)
	}
	return st, raw, true
}

// waitState waits until reboot.json satisfies cond.
func (g *rebootGate) waitState(t *testing.T, what string, timeout time.Duration, cond func(rebootState) bool) rebootState {
	t.Helper()
	var st rebootState
	Until(t, g.d.Name+": "+what, timeout, 15*time.Second, nil, func() bool {
		var ok bool
		st, _, ok = g.state(t)
		return ok && cond(st)
	})
	return st
}

// rewriteState stops paddockd, replaces the times of reboot.json that edit returns and starts paddockd again: the only
// way the gate moves time (plan M20 §8).
func (g *rebootGate) rewriteState(t *testing.T, edit func(raw []byte) (map[string]time.Time, error)) {
	t.Helper()
	d := g.d
	d.Must("sudo systemctl stop paddock-supervisor && ! pgrep -x paddockd")
	_, raw, ok := g.state(t)
	if !ok {
		d.Must("sudo systemctl start paddock-supervisor")
		t.Fatalf("%s: no reboot.json to rewrite", d.Name)
	}
	set, err := edit([]byte(raw))
	var out []byte
	if err == nil {
		out, err = editRebootState([]byte(raw), set)
	}
	if err != nil {
		d.Must("sudo systemctl start paddock-supervisor")
		t.Fatal(err)
	}
	d.MustRootIn(out, "cat > "+rebootStatePath)
	d.Must("sudo systemctl start paddock-supervisor")
	t.Logf("%s: reboot.json rewritten: %s", d.Name, out)
}

// backdatePending sets pending_since rebootBackdate into the past, so the deadline passed a day ago, and returns it.
func (g *rebootGate) backdatePending(t *testing.T) time.Time {
	t.Helper()
	pending := time.Now().UTC().Add(-rebootBackdate).Truncate(time.Second)
	g.rewriteState(t, func([]byte) (map[string]time.Time, error) {
		return map[string]time.Time{"pending_since": pending}, nil
	})
	return pending
}

// device reads the restart status of the device as the server stores it.
func (g *rebootGate) device(t *testing.T) deviceReboot {
	t.Helper()
	var r deviceReboot
	if err := json.Unmarshal(g.d.s.Call(t, http.MethodGet, "/api/v1/devices/"+g.d.ID, nil, http.StatusOK).Body, &r); err != nil {
		t.Fatal(err)
	}
	return r
}

// waitDevice waits, checking in, until the server's restart status of the device satisfies cond.
func (g *rebootGate) waitDevice(t *testing.T, what string, cond func(deviceReboot) bool) deviceReboot {
	t.Helper()
	var r deviceReboot
	last := time.Time{}
	Until(t, g.d.Name+": "+what, 4*time.Minute, 10*time.Second, func() {
		if time.Since(last) > 65*time.Second {
			g.d.Checkin()
			last = time.Now()
		}
	}, func() bool {
		r = g.device(t)
		return cond(r)
	})
	return r
}

// requireSteady fails when the boot ID changes during d.
func (g *rebootGate) requireSteady(t *testing.T, boot string, d time.Duration) {
	t.Helper()
	t.Logf("%s: the boot ID must stay %s for %s", g.d.Name, boot, d)
	for end := time.Now().Add(d); time.Now().Before(end); {
		time.Sleep(30 * time.Second)
		if now := g.d.bootID(t); now != boot {
			t.Fatalf("%s restarted: boot ID %s, was %s", g.d.Name, now, boot)
		}
	}
}

// awaitRestart waits until the agent's restart takes the guest down (two missed SSH probes in a row), unlocks the disk
// with the test VMs' passphrase, checks that a new boot answers and returns when the guest went down.
func (g *rebootGate) awaitRestart(t *testing.T, before string) time.Time {
	t.Helper()
	v := g.d.VM
	var down time.Time
	missed := 0
	Until(t, v.Name+": restart by the agent", rebootRestartWait, 5*time.Second, nil, func() bool {
		if v.sshUp() {
			missed = 0
			return false
		}
		if missed++; missed == 1 {
			down = time.Now()
		}
		return missed >= 2
	})
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	if out, err := v.lib(ctx, "ensure_secrets; unlock_and_wait_ssh "+v.Name+" "+v.port); err != nil {
		t.Fatalf("unlock %s with the passphrase: %v: %s", v.Name, err, out)
	}
	v.requireRebooted(t, before)
	return down
}

// socket calls the self-service socket as rebootUser and decodes GET /v1/reboot's body.
func (g *rebootGate) socket(t *testing.T, method, path string) rebootView {
	t.Helper()
	r := g.d.ssCall(t, &rebootUser, method, path)
	var v rebootView
	if r.Status != http.StatusOK || json.Unmarshal(r.Body, &v) != nil {
		t.Fatalf("%s %s as %s: HTTP %d %s", method, path, rebootUser.name, r.Status, r.Body)
	}
	return v
}

// notice: mode notify with the restart flag set → one notice reaches the session, the server records the pending
// restart, a second tick tells nobody again, and nothing restarts.
func (g *rebootGate) notice(t *testing.T) {
	d := g.d
	boot := d.bootID(t)
	g.apply(t, "reboot policy notify", func() { g.setPolicy(t, "notify") })
	d.Must("sudo touch " + rebootFlag)
	g.waitNotifications(t, "restart notice", rebootNoticeSummaries, 1)
	g.waitDevice(t, "restart pending on the server", func(r deviceReboot) bool { return r.PendingSince != nil })
	WaitLogged(t, "two more ticks of the reboot manager must not notify again", 2*time.Minute+10*time.Second)
	g.requireNotifications(t, rebootNoticeSummaries, 1)
	g.requireNotifications(t, rebootWarningSummaries, 0)
	g.requireSession(t)
	if now := d.bootID(t); now != boot {
		t.Fatalf("%s restarted in mode notify", d.Name)
	}
	g.noDeviceEvents(t, "device.reboot_performed", "device.reboot_failed")
}

// outsideWindow: mode enforce with the deadline passed and a window that opens in six hours → one warning (the
// 24-hour one) naming the opening, the device due then and no restart; a deferral over the socket by the session's
// user moves the restart to the window's next opening, recorded as device.reboot_deferred.
func (g *rebootGate) outsideWindow(t *testing.T) {
	d := g.d
	boot := d.bootID(t)
	now := time.Now().UTC()
	opening := now.Truncate(time.Minute).Add(360 * time.Minute)
	g.apply(t, "a window in six hours and mode enforce", func() {
		d.s.Call(t, http.MethodPut, g.window, windowAt(minuteOfDay(now)+360, 30), http.StatusOK)
		g.setPolicy(t, "enforce")
	})
	g.groupEvent(t, "device_group.maintenance_window_changed", func(map[string]any) bool { return true })
	g.backdatePending(t)
	g.waitNotifications(t, "24-hour restart warning", rebootWarningSummaries, 1)
	st := g.waitState(t, "warning recorded", time.Minute, func(st rebootState) bool { return len(st.Warned.Levels) > 0 })
	if !st.Warned.Target.Equal(opening) || !slices.Equal(st.Warned.Levels, []time.Duration{24 * time.Hour}) || st.FinalWarnedAt != nil {
		t.Fatalf("%s: warned %+v (final %v), want the 24-hour level for %s", d.Name, st.Warned, st.FinalWarnedAt, opening)
	}
	g.waitDevice(t, "due at the window's opening", func(r deviceReboot) bool { return r.DueAt != nil && r.DueAt.Equal(opening) })
	g.requireSteady(t, boot, rebootSteady)

	view := g.socket(t, http.MethodGet, "/v1/reboot")
	if view.State != "scheduled" || view.DueAt == nil || !view.DueAt.Equal(opening) || !view.CanDefer {
		t.Fatalf("%s: GET /v1/reboot %+v, want scheduled at %s, deferrable", d.Name, view, opening)
	}
	next := opening.Add(24 * time.Hour)
	view = g.socket(t, http.MethodPost, "/v1/reboot/defer")
	if view.DueAt == nil || !view.DueAt.Equal(next) || view.DeferralsUsed != 1 {
		t.Fatalf("%s: POST /v1/reboot/defer %+v, want due at %s with one deferral used", d.Name, view, next)
	}
	d.WaitEvent(t, "device.reboot_deferred", 4*time.Minute, func(p map[string]any) bool {
		return p["deferrals_used"] == float64(1) && p["max_deferrals"] == float64(3)
	})
	g.waitDevice(t, "the deferral on the server", func(r deviceReboot) bool {
		return r.DueAt != nil && r.DueAt.Equal(next) && r.DeferralsUsed != nil && *r.DeferralsUsed == 1
	})
	g.requireNotifications(t, rebootWarningSummaries, 1)
	g.requireSession(t)
	if now := d.bootID(t); now != boot {
		t.Fatalf("%s restarted outside its window", d.Name)
	}
	g.noDeviceEvents(t, "device.reboot_performed", "device.reboot_failed")
}

// resume: the flag is cleared and set again, so a new pending restart starts with no warning shown; the window is
// open. With the deadline passed by backdating pending_since, as after a device that slept across it, exactly one
// warning (the 15-minute one) reaches the session at once, the boot ID stays for 5 minutes, and the agent then
// restarts the VM inside the window with the session signed in. device.reboot_performed carries the pending time and
// arrives after the restart.
func (g *rebootGate) resume(t *testing.T) {
	d := g.d
	d.Must("sudo rm -f " + rebootFlag)
	Until(t, d.Name+": reboot state cleared without the flag", 3*time.Minute, 10*time.Second, nil, func() bool {
		_, _, ok := g.state(t)
		return !ok
	})
	now := time.Now().UTC()
	opening := now.Truncate(time.Minute).Add(-10 * time.Minute)
	closing := opening.Add(120 * time.Minute)
	g.apply(t, "an open window", func() {
		d.s.Call(t, http.MethodPut, g.window, windowAt(minuteOfDay(now)-10, 120), http.StatusOK)
	})
	d.Must("sudo touch " + rebootFlag)
	st := g.waitState(t, "new pending restart", 3*time.Minute, func(st rebootState) bool { return !st.PendingSince.IsZero() })
	if len(st.Warned.Levels) > 0 || st.FinalWarnedAt != nil || st.DeferralsUsed != 0 {
		t.Fatalf("%s: the new pending restart starts with %+v", d.Name, st)
	}
	warnings := notificationCount(g.notifyLog(), rebootWarningSummaries)
	boot := d.bootID(t)

	pending := g.backdatePending(t)
	g.waitNotifications(t, "15-minute restart warning", rebootWarningSummaries, warnings+1)
	st = g.waitState(t, "final warning recorded", time.Minute, func(st rebootState) bool { return st.FinalWarnedAt != nil })
	if len(st.Warned.Levels) != 3 {
		t.Fatalf("%s: warned levels %v, want all three marked by one warning", d.Name, st.Warned.Levels)
	}
	warnedAt := *st.FinalWarnedAt
	g.requireSteady(t, boot, rebootSteady)
	g.requireNotifications(t, rebootWarningSummaries, warnings+1)
	g.noDeviceEvents(t, "device.reboot_performed")
	g.requireSession(t)

	down := g.awaitRestart(t, boot)
	t.Logf("%s went down at %s, %s after the 15-minute warning", d.Name, down.UTC().Format(time.RFC3339), down.Sub(warnedAt))
	if down.Before(warnedAt.Add(rebootFinalWarning - time.Minute)) {
		t.Fatalf("%s restarted at %s, earlier than 15 minutes after the warning at %s", d.Name, down, warnedAt)
	}
	if down.Before(opening) || !down.Before(closing) {
		t.Fatalf("%s restarted at %s, outside the window %s–%s", d.Name, down, opening, closing)
	}
	p := d.WaitEvent(t, "device.reboot_performed", 6*time.Minute, nil)
	since, _ := time.Parse(time.RFC3339Nano, stringParam(p, "pending_since"))
	occurred, _ := time.Parse(time.RFC3339Nano, stringParam(p, "occurred_at"))
	if !since.Equal(pending) || p["deferrals_used"] != float64(0) {
		t.Fatalf("%s: device.reboot_performed %v, want pending_since %s and no deferral", d.Name, p, pending)
	}
	if !occurred.After(down) {
		t.Fatalf("%s: device.reboot_performed occurred at %s, before the restart at %s", d.Name, occurred, down)
	}
	Until(t, d.Name+": graphical session of "+rebootUser.name+" after the restart", 3*time.Minute, 5*time.Second, nil, func() bool {
		return slices.ContainsFunc(d.UserSessions(rebootUser.name), graphicalActive)
	})
	// The log of the previous boot would pass startMonitor's readiness check before the new monitor connected.
	d.MustRoot(`h=$(getent passwd ` + strconv.Itoa(rebootUser.uid) + ` | cut -d: -f6); rm -f "$h/` + ssNotifyLog + `"`)
	g.startMonitor(t)
}

// inhibitor: no window, the deadline passed and a block inhibitor of systemd-inhibit held: after the 15-minute warning
// the agent records the inhibited restart and does not restart; with inhibited_since backdated by 24 hours it gives up
// with device.reboot_failed (reason inhibited) and moves the restart a day. The boot ID never changes.
func (g *rebootGate) inhibitor(t *testing.T) {
	d := g.d
	g.apply(t, "no window", func() { d.s.Call(t, http.MethodDelete, g.window, nil, http.StatusNoContent) })
	d.Must("sudo touch " + rebootFlag)
	g.waitState(t, "new pending restart", 3*time.Minute, func(st rebootState) bool { return !st.PendingSince.IsZero() })
	d.Must("sudo systemd-run --quiet --collect --unit=" + rebootInhibitUnit +
		" systemd-inhibit --what=shutdown --mode=block --who=paddock-gate '--why=Paddock reboot gate' sleep infinity")
	Until(t, d.Name+": block inhibitor listed", time.Minute, 2*time.Second, nil, func() bool {
		if d.Must("systemctl is-active "+rebootInhibitUnit+" || true") != "active" {
			return false
		}
		return slices.ContainsFunc(shutdownBlockers(d.Must("systemd-inhibit --list --no-pager")), func(l string) bool {
			return strings.HasPrefix(l, "paddock-gate ")
		})
	})
	warnings := notificationCount(g.notifyLog(), rebootWarningSummaries)
	boot := d.bootID(t)

	g.backdatePending(t)
	g.waitNotifications(t, "15-minute restart warning", rebootWarningSummaries, warnings+1)
	g.requireSession(t)
	g.waitState(t, "restart held by the inhibitor", rebootRestartWait, func(st rebootState) bool {
		return st.InhibitedSince != nil && st.InhibitReason == "inhibited"
	})
	if now := d.bootID(t); now != boot {
		t.Fatalf("%s restarted past a block inhibitor", d.Name)
	}
	g.noDeviceEvents(t, "device.reboot_failed")

	g.rewriteState(t, func(raw []byte) (map[string]time.Time, error) {
		since, err := rebootStateTime(raw, "inhibited_since")
		return map[string]time.Time{"inhibited_since": since.Add(-24 * time.Hour)}, err
	})
	// The agent retries 15 minutes after the held attempt (plan M20 decision 10).
	d.WaitEvent(t, "device.reboot_failed", rebootRestartWait, func(p map[string]any) bool { return p["reason"] == "inhibited" })
	st := g.waitState(t, "give-up recorded", time.Minute, func(st rebootState) bool { return st.InhibitedSince == nil })
	if until := time.Until(st.DeferredUntil); until < 23*time.Hour || until > 25*time.Hour {
		t.Fatalf("%s: deferred_until %s after the give-up, want a day from now", d.Name, st.DeferredUntil)
	}
	if now := d.bootID(t); now != boot {
		t.Fatalf("%s restarted past a block inhibitor", d.Name)
	}
	g.requireSession(t)
	d.Must("sudo systemctl stop " + rebootInhibitUnit + " && sudo rm -f " + rebootFlag)
}

// stringParam is the string param key of an audit event ("" when missing).
func stringParam(p map[string]any, key string) string {
	s, _ := p[key].(string)
	return s
}
