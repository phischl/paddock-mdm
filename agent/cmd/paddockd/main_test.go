package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/phischl/paddock-mdm/agent/internal/fsutil"
	"github.com/phischl/paddock-mdm/agent/internal/paths"
	"github.com/phischl/paddock-mdm/agent/internal/release"
	"github.com/phischl/paddock-mdm/agent/internal/state"
	"github.com/phischl/paddock-mdm/pkg/command"
)

// TestUninstallUnreadablePlanDiscards (PDK-341): a helper that gives up on the agent's unreadable plan removes the plan,
// its binary copy and the then empty directory below /root, which no reboot clears; a manual run with a plan of its
// own leaves the agent's preparation alone.
func TestUninstallUnreadablePlanDiscards(t *testing.T) {
	for name, own := range map[string]bool{"agent's plan": true, "other plan": false} {
		t.Run(name, func(t *testing.T) {
			layout := paths.Layout{Root: t.TempDir()}
			dir := filepath.Dir(layout.UninstallPlan())
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			for _, f := range []string{layout.UninstallPlan(), layout.UninstallBinary()} {
				if err := os.WriteFile(f, []byte("not a plan"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			plan := layout.UninstallPlan()
			if !own {
				plan = filepath.Join(t.TempDir(), "plan.json")
				if err := os.WriteFile(plan, []byte("not a plan"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if code := runUninstall(context.Background(), layout, []string{"--plan", plan}); code != 1 {
				t.Fatalf("exit %d", code)
			}
			_, err := os.Stat(dir)
			if own && !os.IsNotExist(err) {
				t.Fatalf("preparation kept: %v", err)
			}
			if !own {
				for _, f := range []string{layout.UninstallPlan(), layout.UninstallBinary()} {
					if _, err := os.Stat(f); err != nil {
						t.Fatalf("agent's preparation removed: %v", err)
					}
				}
			}
		})
	}
}

// TestPreflightJSON: the subcommand prints the twelve checks as JSON and exits 1 on a device (here an empty root)
// on which a check fails; an unknown flag is an error.
func TestPreflightJSON(t *testing.T) {
	var out bytes.Buffer
	code := run([]string{"--root", t.TempDir(), "preflight", "--json"}, &out)
	var checks []struct{ Name, Status, Detail string }
	if err := json.Unmarshal(out.Bytes(), &checks); err != nil || len(checks) != 12 || checks[0].Name != "os" {
		t.Fatalf("output %q: %v", out.String(), err)
	}
	if checks[0].Status != "fail" || code != 1 {
		t.Errorf("os %s, exit %d; want fail, 1", checks[0].Status, code)
	}
	if code := run([]string{"preflight", "--bogus"}, &out); code != 1 {
		t.Errorf("unknown flag exit %d", code)
	}
}

// TestUnenrollRelease (plan M20 decision 38): a usage error exits 2; a file that is no release file is refused with
// exit 1 before anything reaches the agent; the agent's answer decides exit 0 (started) or 1 (refused, reason
// printed), with one line per passed check.
func TestUnenrollRelease(t *testing.T) {
	layout := paths.Layout{Root: t.TempDir()}
	var out bytes.Buffer
	if code := runUnenroll(context.Background(), layout, nil, &out, testUnenrollDeps("")); code != 2 {
		t.Fatalf("without --release: exit %d", code)
	}
	bad := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(bad, []byte(`{"paddock_release":7}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := runUnenroll(context.Background(), layout, []string{"--release", bad}, &out, testUnenrollDeps("")); code != 1 ||
		!strings.Contains(out.String(), "refused") {
		t.Fatalf("bad file: exit %d, %s", code, out.String())
	}
	if _, err := os.Stat(layout.ReleaseRequest()); !os.IsNotExist(err) {
		t.Fatalf("a bad file reached the agent: %v", err)
	}
	data, err := json.Marshal(command.ReleaseFile{PaddockRelease: 1, DeviceID: "d", Hostname: "pc-1",
		ExpiresAt: testClockStart().Add(time.Hour), Command: []byte("envelope")})
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "release.json")
	if err := os.WriteFile(file, data, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, answer := range []release.Response{
		{Started: true, CommandID: "c-1", Mode: "leave", Checks: []string{"signature", "device and organization"}},
		{Failed: "device and organization", Reason: release.ReasonWrongDevice, Checks: []string{"signature", "payload"}},
		{Deferred: true, Hold: release.ReasonSupervisorUpgrade, CommandID: "c-1", Mode: "leave", Checks: []string{"signature"}},
		{Deferred: true, Hold: release.ReasonAgentUpdate, CommandID: "c-1", Mode: "leave", Failed: "lifetime", Reason: release.ReasonExpired,
			Checks: []string{"signature", "payload", "device and organization"}},
		{Started: true, CommandID: "c-1", Mode: "leave", Failed: "not executed before", Reason: release.ReasonUninstallPending,
			Checks: []string{"signature"}},
		{AwaitsServer: true, CommandID: "c-1", Mode: "leave", Failed: "signature", Reason: release.ReasonSignature},
		{Deferred: true, Online: true, Hold: release.ReasonAgentUpdate, CommandID: "c-1", Mode: "leave", Failed: "lifetime",
			Reason: release.ReasonExpired, Checks: []string{"signature"}},
	} {
		d := testUnenrollDeps("")
		answered := make(chan struct{})
		holdClockUntil(&d, answered)
		go func() {
			defer close(answered)
			for deadline := time.Now().Add(pollerDeadline); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
				// The fake clock of the command side: the request carries its time, and the wall clock would make it stale.
				req, err := release.Claim(layout, d.now())
				if err != nil || req != nil {
					if req == nil || string(req.Envelope) != "envelope" {
						t.Errorf("request %+v %v", req, err)
						return
					}
					answer.Nonce, answer.State = req.Nonce, release.StateDone
					_ = release.Answer(layout, answer)
					return
				}
			}
		}()
		out.Reset()
		code := runUnenroll(context.Background(), layout, []string{"--release", file}, &out, d)
		want := 1
		switch {
		case answer.Started:
			want = 0
		case answer.Deferred, answer.AwaitsServer:
			want = 3
		}
		if code != want || strings.Count(out.String(), "ok ") != len(answer.Checks) || !strings.Contains(out.String(), "not verified yet") {
			t.Fatalf("answer %+v: exit %d, output %s", answer, code, out.String())
		}
		if !strings.Contains(out.String(), answer.Reason) || !strings.Contains(out.String(), answer.Hold) {
			t.Fatalf("reason not printed: %s", out.String())
		}
		if (answer.Deferred || answer.Started || answer.AwaitsServer) && strings.Contains(out.String(), "nothing was removed") {
			t.Fatalf("a deferred removal reported as nothing removed: %s", out.String())
		}
		if (answer.Deferred || answer.AwaitsServer) && !strings.Contains(out.String(), "unless the request is cancelled in the portal") {
			t.Fatalf("the deferred answer omits that a cancel can still stop it: %s", out.String())
		}
		if answer.Deferred && answer.Online != strings.Contains(out.String(), "requested online and confirmed by the server") ||
			answer.Deferred && !answer.Online != strings.Contains(out.String(), "released by file") {
			t.Fatalf("the deferred answer names the wrong origin: %s", out.String())
		}
	}
}

// testClockStart is where every fake clock of these tests starts; the tests never read the wall clock, so they do not
// depend on the date they run on.
func testClockStart() time.Time { return time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC) }

// testUnenrollDeps is a clock that advances with every wait, so the hand-off's minute passes in milliseconds, and a
// fixed state of the uninstall unit.
func testUnenrollDeps(unit string) unenrollDeps {
	var mu sync.Mutex
	now := testClockStart()
	return unenrollDeps{
		now: func() time.Time { mu.Lock(); defer mu.Unlock(); return now },
		sleep: func(_ context.Context, d time.Duration) error {
			time.Sleep(5 * time.Millisecond)
			mu.Lock()
			now = now.Add(d)
			mu.Unlock()
			return nil
		},
		unitState: func(context.Context) string { return unit },
	}
}

// holdClockUntil makes the fake clock of d stand still until done is closed. The hand-off withdraws an unclaimed
// request once Pickup has passed on that clock, which the fake sleep reaches within a few hundred real milliseconds,
// so an agent-side poller starved that long under host load found nothing (PDK-1410, PDK-1412).
func holdClockUntil(d *unenrollDeps, done <-chan struct{}) {
	advance := d.sleep
	d.sleep = func(ctx context.Context, dur time.Duration) error {
		select {
		case <-done:
		case <-ctx.Done():
			return ctx.Err()
		}
		return advance(ctx, dur)
	}
}

// pollerDeadline bounds an agent-side poller in real time; with the clock held it only has to see the placed request.
const pollerDeadline = time.Minute

// TestUnenrollReportsLocalRemoval (review 4 finding 1): when no agent answers (the helper stops the supervisor first)
// or the agent refuses the file, the command checks the device before it claims anything: a running or failed
// uninstall unit, the helper's plan or summary, or a removal in the agent's state is reported with exit 4 and never
// as "nothing was removed"; without any of them, no agent means exit 1 and "no removal was started".
func TestUnenrollReportsLocalRemoval(t *testing.T) {
	envelope, err := json.Marshal(command.ReleaseFile{PaddockRelease: 1, DeviceID: "d", Hostname: "pc-1",
		ExpiresAt: testClockStart().Add(time.Hour), Command: []byte("envelope")})
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "release.json")
	if err := os.WriteFile(file, envelope, 0o600); err != nil {
		t.Fatal(err)
	}
	write := func(t *testing.T, path string) {
		t.Helper()
		if err := fsutil.WriteFile(path, []byte(`{}`), 0o600, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for name, tc := range map[string]struct {
		unit   string
		setup  func(t *testing.T, l paths.Layout)
		answer *release.Response
		want   int
		says   string
	}{
		"no evidence":      {want: 1, says: "no removal was started"},
		"unit active":      {unit: "active", want: 4, says: "paddock-uninstall.service is active"},
		"unit failed":      {unit: "failed", want: 4, says: "paddock-uninstall.service is failed"},
		"plan":             {setup: func(t *testing.T, l paths.Layout) { write(t, l.UninstallPlan()) }, want: 4, says: "removal plan"},
		"summary":          {setup: func(t *testing.T, l paths.Layout) { write(t, l.UninstallSummary()) }, want: 4, says: "removal summary"},
		"pending in state": {setup: func(t *testing.T, l paths.Layout) { savePending(t, l) }, want: 4, says: "removal command c-9"},
		"earlier summary, enrolled again": {setup: func(t *testing.T, l paths.Layout) {
			writeSummary(t, l, "c-1")
			if err := state.Save(l.State(), state.State{DeviceID: "d", Status: state.StatusActive}); err != nil {
				t.Fatal(err)
			}
		}, want: 1, says: "no removal was started"},
		"summary of the pending removal": {setup: func(t *testing.T, l paths.Layout) { writeSummary(t, l, "c-9"); savePending(t, l) },
			want: 4, says: "outcome helper_failed"},
		"state unreadable": {setup: func(t *testing.T, l paths.Layout) {
			write(t, l.State())
			_ = os.WriteFile(l.State(), []byte("{"), 0o600)
		},
			want: 4, says: "agent state unreadable"},
		"refused, no trace": {answer: &release.Response{Failed: "signature", Reason: release.ReasonSignature}, want: 1, says: "nothing was removed"},
		"refused, summary": {setup: func(t *testing.T, l paths.Layout) { write(t, l.UninstallSummary()) },
			answer: &release.Response{Failed: "signature", Reason: release.ReasonSignature}, want: 4, says: "removal summary"},
	} {
		layout := paths.Layout{Root: t.TempDir()}
		if tc.setup != nil {
			tc.setup(t, layout)
		}
		d := testUnenrollDeps(tc.unit)
		if tc.answer != nil {
			answered := make(chan struct{})
			holdClockUntil(&d, answered)
			go func(answer release.Response) {
				defer close(answered)
				for deadline := time.Now().Add(pollerDeadline); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
					if req, err := release.Claim(layout, d.now()); err == nil && req != nil {
						answer.Nonce, answer.State = req.Nonce, release.StateDone
						_ = release.Answer(layout, answer)
						return
					}
				}
			}(*tc.answer)
		}
		var out bytes.Buffer
		code := runUnenroll(context.Background(), layout, []string{"--release", file}, &out, d)
		if code != tc.want || !strings.Contains(out.String(), tc.says) {
			t.Errorf("%s: exit %d, output %s", name, code, out.String())
		}
		if tc.want == 4 && strings.Contains(out.String(), "nothing was removed") {
			t.Errorf("%s: claims nothing was removed with a removal on the device: %s", name, out.String())
		}
	}
}

func savePending(t *testing.T, l paths.Layout) {
	t.Helper()
	if err := state.Save(l.State(), state.State{PendingUninstall: &state.PendingUninstall{CommandID: "c-9", Mode: "leave"}}); err != nil {
		t.Fatal(err)
	}
}

func writeSummary(t *testing.T, l paths.Layout, commandID string) {
	t.Helper()
	data := `{"command_id":"` + commandID + `","mode":"leave","outcome":"helper_failed","delivered":false,"at":"2026-12-01T10:00:00Z"}`
	if err := fsutil.WriteFile(l.UninstallSummary(), []byte(data), 0o600, 0o700); err != nil {
		t.Fatal(err)
	}
}

// TestUnenrollOutcomeUnknown (review 5 finding 1): once the agent took the file, an interrupted run (Ctrl-C) and a
// wait that passes without an answer exit 5 and say the outcome is unknown — never that the file was not used or
// that nothing was removed, because the agent may still start the removal.
func TestUnenrollOutcomeUnknown(t *testing.T) {
	envelope, err := json.Marshal(command.ReleaseFile{PaddockRelease: 1, DeviceID: "d", Hostname: "pc-1",
		ExpiresAt: testClockStart().Add(time.Hour), Command: []byte("envelope")})
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "release.json")
	if err := os.WriteFile(file, envelope, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, interrupted := range []bool{true, false} {
		layout := paths.Layout{Root: t.TempDir()}
		d := testUnenrollDeps("")
		claimed := make(chan struct{})
		holdClockUntil(&d, claimed)
		go func() {
			defer close(claimed)
			for deadline := time.Now().Add(pollerDeadline); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
				// The fake clock, not the wall clock: the request carries its time, and a stale one is never claimed.
				if req, err := release.Claim(layout, d.now()); err == nil && req != nil {
					_ = release.Answer(layout, release.Response{Nonce: req.Nonce, State: release.StateRunning})
					return
				}
			}
		}()
		if interrupted {
			advance := d.sleep
			d.sleep = func(ctx context.Context, wait time.Duration) error {
				select {
				case <-claimed:
					return context.Canceled
				default:
					return advance(ctx, wait)
				}
			}
		}
		var out bytes.Buffer
		code := runUnenroll(context.Background(), layout, []string{"--release", file}, &out, d)
		<-claimed
		if code != 5 || !strings.Contains(out.String(), "whether the removal started is unknown") ||
			strings.Contains(out.String(), "not used") || strings.Contains(out.String(), "nothing was removed") {
			t.Errorf("interrupted %v: exit %d, output %s", interrupted, code, out.String())
		}
	}
}

// TestUnenrollStaleRequestStillRefused (PDK-1320): with the agent side on the command's fake clock, a request that
// is older than 10 minutes on that clock is still refused by the agent and never starts a removal.
func TestUnenrollStaleRequestStillRefused(t *testing.T) {
	envelope, err := json.Marshal(command.ReleaseFile{PaddockRelease: 1, DeviceID: "d", Hostname: "pc-1",
		ExpiresAt: testClockStart().Add(time.Hour), Command: []byte("envelope")})
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "release.json")
	if err := os.WriteFile(file, envelope, 0o600); err != nil {
		t.Fatal(err)
	}
	layout := paths.Layout{Root: t.TempDir()}
	d := testUnenrollDeps("")
	refused := make(chan error, 1)
	polled := make(chan struct{})
	holdClockUntil(&d, polled)
	go func() {
		defer close(polled)
		for deadline := time.Now().Add(pollerDeadline); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
			// A literal ten minutes, not release.Stale: the test must fail if the stale bound is ever raised.
			req, err := release.Claim(layout, d.now().Add(10*time.Minute+time.Second))
			if err != nil || req != nil {
				if req != nil {
					_ = release.Answer(layout, release.Response{Nonce: req.Nonce, State: release.StateDone, Started: true})
				}
				refused <- err
				return
			}
		}
		refused <- nil
	}()
	var out bytes.Buffer
	code := runUnenroll(context.Background(), layout, []string{"--release", file}, &out, d)
	if err := <-refused; err == nil || !strings.Contains(err.Error(), "stale") {
		t.Fatalf("a request older than 10 minutes on the fake clock was not refused as stale: %v", err)
	}
	if code == 0 {
		t.Fatalf("a stale request reported a started removal: %s", out.String())
	}
}
