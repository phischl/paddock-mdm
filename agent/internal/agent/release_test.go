package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/phischl/paddock-mdm/agent/internal/fsutil"
	"github.com/phischl/paddock-mdm/agent/internal/release"
	"github.com/phischl/paddock-mdm/agent/internal/state"
	"github.com/phischl/paddock-mdm/agent/internal/supervisorpkg"
	"github.com/phischl/paddock-mdm/agent/internal/testgw"
	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/pkg/command"
	"github.com/phischl/paddock-mdm/pkg/protocol"
)

const releaseCmdID = "0190f000-0000-7000-8000-0000000000e1"

func releaseEnvelope(t *testing.T, id, device, typ string, expires time.Time) []byte {
	t.Helper()
	return testgw.SignedCommand(t, command.Command{CommandID: id, DeviceID: device, OrganizationID: testgw.OrgID, Type: typ,
		Params:   json.RawMessage(`{"mode":"leave","delivery":"release_file"}`),
		IssuedAt: time.Now().UTC().Add(-time.Hour).Truncate(time.Second), ExpiresAt: expires})
}

// handRelease writes a release request as `paddockd unenroll --release` does and lets the agent answer it.
func handRelease(t *testing.T, a *Agent, envelope []byte) release.Response {
	t.Helper()
	data, err := json.Marshal(release.Request{Nonce: "n1", Envelope: envelope, RequestedAt: a.d.Now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	if err := fsutil.WriteFile(a.d.Layout.ReleaseRequest(), data, 0o600, 0o700); err != nil {
		t.Fatal(err)
	}
	a.handleReleaseRequest(context.Background())
	raw, err := os.ReadFile(a.d.Layout.ReleaseResponse())
	if err != nil {
		t.Fatal(err)
	}
	var resp release.Response
	if err := json.Unmarshal(raw, &resp); err != nil || resp.Nonce != "n1" || resp.State != release.StateDone {
		t.Fatalf("response %s: %v", raw, err)
	}
	if _, err := os.Stat(a.d.Layout.ReleaseRequest()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("request not claimed: %v", err)
	}
	return resp
}

func releaseAgent(t *testing.T) (*Agent, *[][]string, *testgw.Gateway) {
	t.Helper()
	a, launched, g := uninstallAgentGW(t)
	a.current = &bundle.Bundle{Keys: testgw.CommandKeys()}
	return a, launched, g
}

// TestReleaseFileOffline (plan M20 decision 38, F-21-2): with the server unreachable, a valid release file starts the
// removal at once; the result is kept for the server, and the same command delivered online afterwards is not
// executed again.
func TestReleaseFileOffline(t *testing.T) {
	a, launched, g := releaseAgent(t)
	g.ResultFail = http.StatusServiceUnavailable
	env := releaseEnvelope(t, releaseCmdID, testgw.DeviceID, command.TypeUninstall, time.Now().Add(time.Hour))
	resp := handRelease(t, a, env)
	if !resp.Started || resp.CommandID != releaseCmdID || resp.Mode != command.UninstallLeave || resp.Failed != "" ||
		!slices.Equal(resp.Checks, releaseChecks) {
		t.Fatalf("response %+v", resp)
	}
	if len(*launched) != 1 || a.st.PendingUninstall == nil || !a.st.PendingUninstall.Released || a.st.PendingUninstall.LaunchedAt == nil {
		t.Fatalf("launched %v, pending %+v", *launched, a.st.PendingUninstall)
	}
	if len(a.st.CommandResults) != 1 || a.st.CommandResults[0].CommandID != releaseCmdID {
		t.Fatalf("result not kept for the server: %+v", a.st.CommandResults)
	}
	a.handleCommands(context.Background(), []json.RawMessage{env})
	if len(a.st.CommandResults) != 1 || len(*launched) != 1 {
		t.Fatalf("executed twice: results %+v, launched %v", a.st.CommandResults, *launched)
	}
	// A refusal of the result after the removal started does not undo it.
	g.ResultFail = http.StatusConflict
	a.postResults(context.Background())
	if a.st.PendingUninstall == nil {
		t.Fatal("a started removal was withdrawn")
	}
}

// TestReleaseFileServerReachable: the result reaches the server before the removal starts; a server that refuses it
// (the request was cancelled) withdraws the removal as for a delivered command.
func TestReleaseFileServerReachable(t *testing.T) {
	a, launched, g := releaseAgent(t)
	resp := handRelease(t, a, releaseEnvelope(t, releaseCmdID, testgw.DeviceID, command.TypeUninstall, time.Now().Add(time.Hour)))
	if !resp.Started || len(*launched) != 1 || len(a.st.CommandResults) != 0 || !a.st.PendingUninstall.Reported {
		t.Fatalf("response %+v, launched %v, state %+v", resp, *launched, a.st.PendingUninstall)
	}
	if _, ok := g.Results[releaseCmdID]; !ok {
		t.Fatalf("result not reported: %v", g.Results)
	}

	a, launched, g = releaseAgent(t)
	g.ResultFail = http.StatusConflict
	resp = handRelease(t, a, releaseEnvelope(t, releaseCmdID, testgw.DeviceID, command.TypeUninstall, time.Now().Add(time.Hour)))
	if resp.Started || resp.Failed != checkAccepted || resp.Reason != release.ReasonWithdrawn || len(*launched) != 0 ||
		a.st.PendingUninstall != nil {
		t.Fatalf("cancelled: %+v, launched %v", resp, *launched)
	}
	if _, err := os.Stat(a.d.Layout.UninstallPlan()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("plan kept: %v", err)
	}
}

// TestReleaseFileRefused (plan M20 decision 38): a file for another device, of another type, expired, tampered, or
// already executed is refused with the failed check; nothing is prepared or started.
func TestReleaseFileRefused(t *testing.T) {
	valid := releaseEnvelope(t, releaseCmdID, testgw.DeviceID, command.TypeUninstall, time.Now().Add(time.Hour))
	tampered := append([]byte(nil), valid...)
	tampered[len(tampered)-5] ^= 0x01
	for name, tc := range map[string]struct {
		env            []byte
		failed, reason string
	}{
		"other device": {releaseEnvelope(t, releaseCmdID, "0190f000-0000-7000-8000-00000000ffff", command.TypeUninstall,
			time.Now().Add(time.Hour)), checkDevice, release.ReasonWrongDevice},
		"wrong type": {releaseEnvelope(t, releaseCmdID, testgw.DeviceID, command.TypeRotateAdminPassword, time.Now().Add(time.Hour)),
			checkType, release.ReasonWrongType},
		"expired": {releaseEnvelope(t, releaseCmdID, testgw.DeviceID, command.TypeUninstall, time.Now().Add(-10*time.Minute)),
			checkLifetime, release.ReasonExpired},
		"tampered": {tampered, "", ""},
	} {
		a, launched, _ := releaseAgent(t)
		resp := handRelease(t, a, tc.env)
		if resp.Started || resp.Failed == "" || (tc.failed != "" && (resp.Failed != tc.failed || resp.Reason != tc.reason)) {
			t.Errorf("%s: %+v", name, resp)
		}
		if len(*launched) != 0 || a.st.PendingUninstall != nil || len(a.st.CommandResults) != 0 {
			t.Errorf("%s: launched %v, pending %+v", name, *launched, a.st.PendingUninstall)
		}
		if _, err := os.Stat(a.d.Layout.UninstallPlan()); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: plan written: %v", name, err)
		}
	}

	a, launched, _ := releaseAgent(t)
	a.st.ExecutedCommands = map[string]time.Time{releaseCmdID: a.d.Now()}
	if resp := handRelease(t, a, valid); resp.Started || resp.Failed != checkExecuted || resp.Reason != release.ReasonExecuted ||
		len(*launched) != 0 {
		t.Fatalf("replayed: %+v, launched %v", resp, *launched)
	}
	a.current = &bundle.Bundle{}
	a.st.ExecutedCommands = nil
	if resp := handRelease(t, a, valid); resp.Started || resp.Reason != release.ReasonNoKeys {
		t.Fatalf("without command keys: %+v", resp)
	}
}

// TestReleaseFileUninstallRefusal: the uninstall handler's own refusal (a revocation handed within 24 hours) is
// reported with its reason, and the result is kept for the server as for a delivered command.
func TestReleaseFileUninstallRefusal(t *testing.T) {
	a, launched, g := releaseAgent(t)
	g.ResultFail = http.StatusServiceUnavailable
	a.st.HandedRevocations = map[string]time.Time{"h": a.d.Now().Add(-time.Hour)}
	resp := handRelease(t, a, releaseEnvelope(t, releaseCmdID, testgw.DeviceID, command.TypeUninstall, time.Now().Add(time.Hour)))
	if resp.Started || resp.Failed != checkAccepted || resp.Reason != "revocation_pending" || len(*launched) != 0 ||
		len(a.st.CommandResults) != 1 || a.st.CommandResults[0].Status != protocol.CommandFailed {
		t.Fatalf("response %+v, launched %v, results %+v", resp, *launched, a.st.CommandResults)
	}
}

// TestUninstallDeliveryParam: delivery online and release_file are valid params; any other value is invalid_params.
func TestUninstallDeliveryParam(t *testing.T) {
	for params, want := range map[string]string{`{"mode":"leave","delivery":"online"}`: protocol.CommandSucceeded,
		`{"mode":"leave","delivery":"release_file"}`: protocol.CommandSucceeded, `{"mode":"leave","delivery":"usb"}`: protocol.CommandFailed} {
		a, _ := uninstallAgent(t)
		if status, _ := a.uninstallCommand(context.Background(), uninstallCmd(params)); status != want {
			t.Errorf("%s: %s, want %s", params, status, want)
		}
	}
}

// TestReleaseFileDeferredBySupervisorUpgrade (review 1 finding 2): while a supervisor upgrade runs, the file is accepted
// and the answer is deferred, not a refusal; offline, the session tick starts the released removal once the upgrade
// ended, without a check-in. An accepted online removal whose result the server has not accepted is never started by
// the tick.
func TestReleaseFileDeferredBySupervisorUpgrade(t *testing.T) {
	a, launched, g := releaseAgent(t)
	g.ResultFail = http.StatusServiceUnavailable
	now := time.Now().UTC()
	a.d.Now = func() time.Time { return now }
	marker := `{"version":"1.2.0","from_version":"1.1.0","started_at":"` + now.Add(-time.Minute).Format(time.RFC3339) + `"}`
	if err := fsutil.WriteFile(a.d.Layout.SupervisorUpgrade(), []byte(marker), 0o600, 0o700); err != nil {
		t.Fatal(err)
	}
	resp := handRelease(t, a, releaseEnvelope(t, releaseCmdID, testgw.DeviceID, command.TypeUninstall, now.Add(time.Hour)))
	if resp.Started || !resp.Deferred || resp.Failed != "" || resp.Hold != release.ReasonSupervisorUpgrade || len(*launched) != 0 {
		t.Fatalf("response %+v, launched %v", resp, *launched)
	}
	if st, _ := state.Load(a.d.Layout.State()); st.PendingUninstall == nil || !st.PendingUninstall.Released {
		t.Fatalf("released mark not persisted: %+v", st.PendingUninstall)
	}
	a.launchReleased(context.Background())
	if len(*launched) != 0 {
		t.Fatal("started during the supervisor upgrade")
	}
	if err := supervisorpkg.WriteResult(a.d.Layout, supervisorpkg.Result{Version: "1.2.0", FromVersion: "1.1.0",
		Outcome: protocol.SupervisorOutcomeRolledBack, At: now}); err != nil {
		t.Fatal(err)
	}
	a.launchReleased(context.Background())
	a.launchReleased(context.Background())
	if len(*launched) != 1 || a.st.PendingUninstall.LaunchedAt == nil {
		t.Fatalf("launched %v after the upgrade ended", *launched)
	}
	// Running the file again reports the started removal instead of a refusal.
	if resp := handRelease(t, a, releaseEnvelope(t, releaseCmdID, testgw.DeviceID, command.TypeUninstall, now.Add(time.Hour))); !resp.Started {
		t.Fatalf("second run: %+v", resp)
	}

	online, onlineLaunched, _ := releaseAgent(t)
	if status, _ := online.uninstallCommand(context.Background(), uninstallCmd(`{"mode":"leave"}`)); status != protocol.CommandSucceeded {
		t.Fatal(status)
	}
	online.launchReleased(context.Background())
	if len(*onlineLaunched) != 0 {
		t.Fatal("the tick started an online removal the server has not accepted")
	}
}

// TestReleaseFileAdoptsAcceptedRemoval (review 1 finding 4): an agent that stopped after accepting the file's command
// but before releasing it leaves a pending removal that no check-in resolves offline; running the file again adopts
// it, keeps its result for the server and starts the removal. A pending removal of another command refuses the file.
func TestReleaseFileAdoptsAcceptedRemoval(t *testing.T) {
	a, launched, g := releaseAgent(t)
	g.ResultFail = http.StatusServiceUnavailable
	cmd := &command.Command{CommandID: releaseCmdID, DeviceID: testgw.DeviceID, OrganizationID: testgw.OrgID, Type: command.TypeUninstall,
		Params: json.RawMessage(`{"mode":"leave","delivery":"release_file"}`), IssuedAt: time.Now().UTC().Add(-time.Hour)}
	a.st.ExecutedCommands = map[string]time.Time{releaseCmdID: a.d.Now()}
	if status, _ := a.uninstallCommand(context.Background(), cmd); status != protocol.CommandSucceeded {
		t.Fatal(status)
	}
	resp := handRelease(t, a, releaseEnvelope(t, releaseCmdID, testgw.DeviceID, command.TypeUninstall, time.Now().Add(time.Hour)))
	if !resp.Started || len(*launched) != 1 || !a.st.PendingUninstall.Released {
		t.Fatalf("response %+v, launched %v", resp, *launched)
	}
	if len(a.st.CommandResults) != 1 || a.st.CommandResults[0].CommandID != releaseCmdID || a.st.CommandResults[0].Status != protocol.CommandSucceeded {
		t.Fatalf("result for the server %+v", a.st.CommandResults)
	}

	b, bLaunched, _ := releaseAgent(t)
	if status, _ := b.uninstallCommand(context.Background(), uninstallCmd(`{"mode":"leave"}`)); status != protocol.CommandSucceeded {
		t.Fatal(status)
	}
	resp = handRelease(t, b, releaseEnvelope(t, releaseCmdID, testgw.DeviceID, command.TypeUninstall, time.Now().Add(time.Hour)))
	if resp.Started || resp.Deferred || resp.Reason != release.ReasonUninstallPending || len(*bLaunched) != 0 {
		t.Fatalf("other pending command: %+v, launched %v", resp, *bLaunched)
	}
}

// TestReleaseFileDeferredByInterruptedStart (review 1 finding 2): an agent stop that interrupts systemd-run leaves the
// released removal deferred, not refused; the next session tick starts it.
func TestReleaseFileDeferredByInterruptedStart(t *testing.T) {
	a, launched, g := releaseAgent(t)
	g.ResultFail = http.StatusServiceUnavailable
	ctx, cancel := context.WithCancel(context.Background())
	run := a.d.RunUnit
	a.d.RunUnit = func(context.Context, string, ...string) error {
		cancel()
		return errors.New("signal: terminated")
	}
	resp := a.release(ctx, releaseEnvelope(t, releaseCmdID, testgw.DeviceID, command.TypeUninstall, time.Now().Add(time.Hour)))
	if resp.Started || !resp.Deferred || resp.Hold != release.ReasonStartDeferred || resp.Failed != "" {
		t.Fatalf("response %+v", resp)
	}
	a.d.RunUnit = run
	a.launchReleased(context.Background())
	if len(*launched) != 1 || a.st.PendingUninstall == nil || a.st.PendingUninstall.LaunchedAt == nil {
		t.Fatalf("launched %v, pending %+v", *launched, a.st.PendingUninstall)
	}
}

// TestReleaseFileWaitsForAgentTrial (review 2 finding 1): while a new agent version is in its A/B trial (or an agent
// update waits for the supervisor), a released removal is deferred and the tick does not start it, so it cannot race
// the supervisor's switch or rollback; once the trial ended, the tick starts it under the version then running.
func TestReleaseFileWaitsForAgentTrial(t *testing.T) {
	for _, hold := range []func(a *Agent) string{
		func(a *Agent) string { return a.d.Layout.Probation() },
		func(a *Agent) string { return a.d.Layout.UpdateRequest() },
	} {
		a, launched, g := releaseAgent(t)
		g.ResultFail = http.StatusServiceUnavailable
		if err := fsutil.WriteFile(hold(a), []byte(`{"version":"1.2.0"}`), 0o600, 0o700); err != nil {
			t.Fatal(err)
		}
		resp := handRelease(t, a, releaseEnvelope(t, releaseCmdID, testgw.DeviceID, command.TypeUninstall, time.Now().Add(time.Hour)))
		if !resp.Deferred || resp.Hold != release.ReasonAgentUpdate || resp.Failed != "" || len(*launched) != 0 {
			t.Fatalf("response %+v, launched %v", resp, *launched)
		}
		a.launchReleased(context.Background())
		if len(*launched) != 0 {
			t.Fatal("started during the agent trial")
		}
		if err := os.Remove(hold(a)); err != nil {
			t.Fatal(err)
		}
		a.launchReleased(context.Background())
		if len(*launched) != 1 || a.st.PendingUninstall.LaunchedAt == nil {
			t.Fatalf("launched %v after the trial ended", *launched)
		}
	}
}

// TestReleaseFileRerunReportsPending (review 2 finding 2): after a deferred answer, running a file again reports the
// pending removal before anything else; an expired file or another command's file is not used, and the answer says
// so without claiming that nothing will be removed. Once started, a re-run reports it started.
func TestReleaseFileRerunReportsPending(t *testing.T) {
	a, launched, g := releaseAgent(t)
	g.ResultFail = http.StatusServiceUnavailable
	if err := fsutil.WriteFile(a.d.Layout.Probation(), []byte(`{"version":"1.2.0"}`), 0o600, 0o700); err != nil {
		t.Fatal(err)
	}
	if resp := handRelease(t, a, releaseEnvelope(t, releaseCmdID, testgw.DeviceID, command.TypeUninstall, time.Now().Add(time.Hour))); !resp.Deferred {
		t.Fatalf("first run %+v", resp)
	}
	for name, tc := range map[string]struct {
		envelope       []byte
		failed, reason string
	}{
		"same file":    {envelope: releaseEnvelope(t, releaseCmdID, testgw.DeviceID, command.TypeUninstall, time.Now().Add(time.Hour))},
		"expired file": {releaseEnvelope(t, releaseCmdID, testgw.DeviceID, command.TypeUninstall, time.Now().Add(-10*time.Minute)), checkLifetime, release.ReasonExpired},
		"other file": {releaseEnvelope(t, "0190f000-0000-7000-8000-0000000000e2", testgw.DeviceID, command.TypeUninstall, time.Now().Add(time.Hour)),
			checkExecuted, release.ReasonUninstallPending},
	} {
		resp := handRelease(t, a, tc.envelope)
		if !resp.Deferred || resp.Started || resp.Hold != release.ReasonAgentUpdate || resp.CommandID != releaseCmdID ||
			resp.Failed != tc.failed || resp.Reason != tc.reason || len(*launched) != 0 {
			t.Fatalf("%s: %+v, launched %v", name, resp, *launched)
		}
	}
	if err := os.Remove(a.d.Layout.Probation()); err != nil {
		t.Fatal(err)
	}
	a.launchReleased(context.Background())
	resp := handRelease(t, a, releaseEnvelope(t, releaseCmdID, testgw.DeviceID, command.TypeUninstall, time.Now().Add(-10*time.Minute)))
	if !resp.Started || resp.Deferred || resp.Reason != release.ReasonExpired || len(*launched) != 1 {
		t.Fatalf("after the start: %+v, launched %v", resp, *launched)
	}
}

// TestReleaseFileWaitLoggedOnce (review 2 finding 5): the tick retries a held removal every 10 seconds but logs the
// wait once per change of its cause.
func TestReleaseFileWaitLoggedOnce(t *testing.T) {
	a, _, g := releaseAgent(t)
	g.ResultFail = http.StatusServiceUnavailable
	if err := fsutil.WriteFile(a.d.Layout.Probation(), []byte(`{"version":"1.2.0"}`), 0o600, 0o700); err != nil {
		t.Fatal(err)
	}
	if resp := handRelease(t, a, releaseEnvelope(t, releaseCmdID, testgw.DeviceID, command.TypeUninstall, time.Now().Add(time.Hour))); !resp.Deferred {
		t.Fatalf("response %+v", resp)
	}
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	for range 3 {
		a.launchReleased(context.Background())
	}
	if n := strings.Count(buf.String(), "removal of Paddock waits"); n != 0 {
		t.Fatalf("an unchanged wait logged %d times: %s", n, buf.String())
	}
	now := time.Now().UTC()
	marker := `{"version":"1.2.0","from_version":"1.1.0","started_at":"` + now.Add(-time.Minute).Format(time.RFC3339) + `"}`
	if err := fsutil.WriteFile(a.d.Layout.SupervisorUpgrade(), []byte(marker), 0o600, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(a.d.Layout.Probation()); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		a.launchReleased(context.Background())
	}
	if n := strings.Count(buf.String(), "removal of Paddock waits"); n != 1 {
		t.Fatalf("a changed wait logged %d times: %s", n, buf.String())
	}
}

// TestReleaseFileReportsEveryPendingState (review 3 finding 1): whatever file is run, a removal pending on the device
// is reported from its state — accepted online or left unreleased by a stopped agent (awaits the server), released and
// held (deferred), or running (started) — and a file that is expired, badly signed or of another command is not used.
// Only the same command's file releases an unreleased removal.
func TestReleaseFileReportsEveryPendingState(t *testing.T) {
	const otherID = "0190f000-0000-7000-8000-0000000000e2"
	same := releaseEnvelope(t, releaseCmdID, testgw.DeviceID, command.TypeUninstall, time.Now().Add(time.Hour))
	badSignature := append([]byte(nil), same...)
	badSignature[len(badSignature)-5] ^= 0x01
	files := map[string]struct {
		envelope       []byte
		failed, reason string
	}{
		"same":          {envelope: same},
		"expired":       {releaseEnvelope(t, releaseCmdID, testgw.DeviceID, command.TypeUninstall, time.Now().Add(-10*time.Minute)), checkLifetime, release.ReasonExpired},
		"bad signature": {badSignature, checkSignature, release.ReasonSignature},
		"other":         {releaseEnvelope(t, otherID, testgw.DeviceID, command.TypeUninstall, time.Now().Add(time.Hour)), checkExecuted, release.ReasonUninstallPending},
	}
	type want struct{ started, deferred, awaits, online bool }
	states := map[string]struct {
		setup func(t *testing.T, a *Agent)
		want  want
		// adopted is the outcome when the same command's file releases the removal.
		adopted want
	}{
		"unreleased after a stop": {
			setup: func(t *testing.T, a *Agent) {
				cmd := &command.Command{CommandID: releaseCmdID, DeviceID: testgw.DeviceID, OrganizationID: testgw.OrgID, Type: command.TypeUninstall,
					Params: json.RawMessage(`{"mode":"leave","delivery":"release_file"}`), IssuedAt: time.Now().UTC().Add(-time.Hour)}
				a.st.ExecutedCommands = map[string]time.Time{releaseCmdID: a.d.Now()}
				if status, _ := a.uninstallCommand(context.Background(), cmd); status != protocol.CommandSucceeded {
					t.Fatal(status)
				}
			},
			want: want{awaits: true}, adopted: want{started: true},
		},
		"started online": {
			setup: func(t *testing.T, a *Agent) {
				cmd := &command.Command{CommandID: releaseCmdID, DeviceID: testgw.DeviceID, OrganizationID: testgw.OrgID, Type: command.TypeUninstall,
					Params: json.RawMessage(`{"mode":"leave"}`), IssuedAt: time.Now().UTC().Add(-time.Hour)}
				if status, _ := a.uninstallCommand(context.Background(), cmd); status != protocol.CommandSucceeded {
					t.Fatal(status)
				}
				a.st.PendingUninstall.Reported = true
				a.launchUninstall(context.Background())
				if a.st.PendingUninstall.LaunchedAt == nil {
					t.Fatal("online removal not launched")
				}
			},
			want: want{started: true}, adopted: want{started: true},
		},
		"confirmed online and held": {
			setup: func(t *testing.T, a *Agent) {
				cmd := &command.Command{CommandID: releaseCmdID, DeviceID: testgw.DeviceID, OrganizationID: testgw.OrgID, Type: command.TypeUninstall,
					Params: json.RawMessage(`{"mode":"leave"}`), IssuedAt: time.Now().UTC().Add(-time.Hour)}
				if status, _ := a.uninstallCommand(context.Background(), cmd); status != protocol.CommandSucceeded {
					t.Fatal(status)
				}
				a.st.PendingUninstall.Reported = true
				a.st.CommandResults = nil
				if err := fsutil.WriteFile(a.d.Layout.Probation(), []byte(`{"version":"1.2.0"}`), 0o600, 0o700); err != nil {
					t.Fatal(err)
				}
			},
			want: want{deferred: true, online: true}, adopted: want{deferred: true},
		},
		"released and held": {
			setup: func(t *testing.T, a *Agent) {
				if err := fsutil.WriteFile(a.d.Layout.Probation(), []byte(`{"version":"1.2.0"}`), 0o600, 0o700); err != nil {
					t.Fatal(err)
				}
				if resp := handRelease(t, a, same); !resp.Deferred {
					t.Fatalf("setup %+v", resp)
				}
			},
			want: want{deferred: true}, adopted: want{deferred: true},
		},
		"released and started": {
			setup: func(t *testing.T, a *Agent) {
				if resp := handRelease(t, a, same); !resp.Started {
					t.Fatalf("setup %+v", resp)
				}
			},
			want: want{started: true}, adopted: want{started: true},
		},
	}
	for stateName, st := range states {
		for fileName, f := range files {
			a, launched, g := releaseAgent(t)
			g.ResultFail = http.StatusServiceUnavailable
			st.setup(t, a)
			before := len(*launched)
			resp := handRelease(t, a, f.envelope)
			w := st.want
			if fileName == "same" {
				w = st.adopted
			}
			got := want{resp.Started, resp.Deferred, resp.AwaitsServer, resp.Online}
			if got != w || resp.Failed != f.failed || resp.Reason != f.reason || resp.CommandID != releaseCmdID ||
				(resp.Deferred && resp.Hold != release.ReasonAgentUpdate) {
				t.Errorf("%s × %s: %+v", stateName, fileName, resp)
			}
			if fileName != "same" && len(*launched) != before {
				t.Errorf("%s × %s: a file that was not used started the removal", stateName, fileName)
			}
		}
	}
}

// TestReleaseFileReapsStoppedHelper (review 4 finding 2): a launched helper that stopped before removing anything
// (plan gone, unit inactive) is not answered "started"; the run reaps it first (helper_failed, nothing removed) and
// judges the file afresh: an expired file is refused with nothing pending, the same valid file starts a new helper.
func TestReleaseFileReapsStoppedHelper(t *testing.T) {
	for _, expired := range []bool{true, false} {
		a, launched, g := releaseAgent(t)
		g.ResultFail = http.StatusServiceUnavailable
		same := releaseEnvelope(t, releaseCmdID, testgw.DeviceID, command.TypeUninstall, time.Now().Add(time.Hour))
		if resp := handRelease(t, a, same); !resp.Started {
			t.Fatalf("setup %+v", resp)
		}
		run := a.d.RunUnit
		a.d.RunUnit = func(ctx context.Context, name string, args ...string) error {
			if name == "systemctl" && slices.Contains(args, "is-active") {
				return errors.New("exit status 3")
			}
			return run(ctx, name, args...)
		}
		if err := os.Remove(a.d.Layout.UninstallPlan()); err != nil {
			t.Fatal(err)
		}
		before := len(*launched)
		if expired {
			resp := handRelease(t, a, releaseEnvelope(t, releaseCmdID, testgw.DeviceID, command.TypeUninstall, time.Now().Add(-10*time.Minute)))
			if resp.Started || resp.Deferred || resp.AwaitsServer || resp.Reason != release.ReasonExpired || a.st.PendingUninstall != nil {
				t.Fatalf("expired: %+v, pending %+v", resp, a.st.PendingUninstall)
			}
			continue
		}
		resp := handRelease(t, a, same)
		if !resp.Started || len(*launched) != before+1 || a.st.PendingUninstall == nil || !a.st.PendingUninstall.Released {
			t.Fatalf("same: %+v, launched %v", resp, *launched)
		}
	}
}
