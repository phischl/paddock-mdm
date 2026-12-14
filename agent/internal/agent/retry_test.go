package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/phischl/paddock-mdm/agent/internal/fsutil"
	"github.com/phischl/paddock-mdm/agent/internal/state"
	"github.com/phischl/paddock-mdm/agent/internal/testgw"
	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/pkg/command"
	"github.com/phischl/paddock-mdm/pkg/protocol"
)

// retryUninstallEnv is a signed leave uninstall for the test gateway's device, valid for a day of real time.
func retryUninstallEnv(t *testing.T, id string) json.RawMessage {
	t.Helper()
	c := testCommand(id, command.TypeUninstall, time.Now().UTC().Truncate(time.Second))
	c.ExpiresAt = c.IssuedAt.Add(48 * time.Hour)
	c.Params = json.RawMessage(`{"mode":"leave"}`)
	return testgw.SignedCommand(t, c)
}

// retryCheckin is the command part of one offboarded check-in: run the served envelopes, then post the results.
func retryCheckin(a *Agent, envelopes ...json.RawMessage) {
	a.handleCommands(context.Background(), envelopes)
	a.postResults(context.Background())
}

// TestRetryKeepsTheRevocationGate (plan M17 amendment y decision 4 and test table y-4, main decisions-alpha12 §9 Q3):
// a retried uninstall evaluates the revocation gate anew. With a Lock or a Destroy handed over (executed by
// paddock-revoke, not only stored) one hour ago, the uninstall the offboarded check-in serves again is refused at every
// retry, still just before 24 hours; the removal never starts and the self-lock token stays. After 24 hours the next
// check-in accepts it and the removal starts once.
func TestRetryKeepsTheRevocationGate(t *testing.T) {
	for name, payload := range map[string]string{"lock": `{"action":"lock"}`, "destroy": `{"action":"destroy"}`} {
		t.Run(name, func(t *testing.T) {
			a, launched, g := uninstallAgentGW(t)
			a.current = &bundle.Bundle{Keys: testgw.CommandKeys()}
			base, offset := time.Now(), time.Duration(0)
			a.d.Now = func() time.Time { return base.Add(offset) }
			a.d.Revoke = revokeOutcomes["executed"]
			token := a.d.Layout.Join(selfLockFile)
			if err := fsutil.WriteFile(token, []byte("self-lock-token"), 0o600, 0o700); err != nil {
				t.Fatal(err)
			}
			a.handRevocations(context.Background(), []json.RawMessage{revocationEnvelope(t, payload)})
			env := retryUninstallEnv(t, "0190f000-0000-7000-8000-0000000000r1")
			refused := func(at time.Duration) {
				t.Helper()
				offset = at
				delete(g.Results, "0190f000-0000-7000-8000-0000000000r1")
				retryCheckin(a, env)
				res := g.Results["0190f000-0000-7000-8000-0000000000r1"]
				var body map[string]any
				_ = json.Unmarshal(res.Result, &body)
				if res.Status != protocol.CommandFailed || body["reason"] != "revocation_pending" {
					t.Fatalf("at %s: result %s %s, want revocation_pending", at, res.Status, res.Result)
				}
				if _, kept := a.st.ExecutedCommands["0190f000-0000-7000-8000-0000000000r1"]; kept || a.st.PendingUninstall != nil {
					t.Fatalf("at %s: executed %v, pending %+v", at, a.st.ExecutedCommands, a.st.PendingUninstall)
				}
				a.launchUninstall(context.Background())
				if len(*launched) != 0 {
					t.Fatalf("at %s: removal started: %v", at, *launched)
				}
				if data, err := os.ReadFile(token); err != nil || string(data) != "self-lock-token" {
					t.Fatalf("at %s: self-lock token %q, %v", at, data, err)
				}
			}
			for _, at := range []time.Duration{time.Hour, 2 * time.Hour, 3 * time.Hour, 24*time.Hour - time.Minute} {
				refused(at)
			}
			offset = 24*time.Hour + time.Minute
			retryCheckin(a, env)
			if res := g.Results["0190f000-0000-7000-8000-0000000000r1"]; res.Status != protocol.CommandSucceeded ||
				a.st.PendingUninstall == nil || !a.st.PendingUninstall.Reported {
				t.Fatalf("after 24 h: result %+v, pending %+v", res, a.st.PendingUninstall)
			}
			if _, kept := a.st.ExecutedCommands["0190f000-0000-7000-8000-0000000000r1"]; !kept {
				t.Fatal("an accepted uninstall was forgotten")
			}
			a.launchUninstall(context.Background())
			a.launchUninstall(context.Background())
			if len(*launched) != 1 {
				t.Fatalf("launched %v, want once", *launched)
			}
		})
	}
}

// TestRefusedUninstallRetriedAfterAck (plan M17 amendment y decision 4): only an accepted (2xx) refusal with a reason
// that can pass forgets the command ID; invalid_params, a 404 or 409 answer and a failed post keep it, and a failed post
// keeps the result for the next check-in.
func TestRefusedUninstallRetriedAfterAck(t *testing.T) {
	refusal := func(reason string) state.CommandResult {
		return state.CommandResult{CommandID: "c-1", Status: protocol.CommandFailed, Type: command.TypeUninstall,
			Result: json.RawMessage(`{"accepted":false,"reason":"` + reason + `"}`)}
	}
	for name, tc := range map[string]struct {
		result     state.CommandResult
		answer     int
		forgotten  bool
		resultKept bool
	}{
		"revocation_pending": {result: refusal("revocation_pending"), forgotten: true},
		"conversion_pending": {result: refusal("conversion_pending"), forgotten: true},
		"helper_failed":      {result: refusal("helper_failed"), forgotten: true},
		"invalid_params":     {result: refusal("invalid_params")},
		"not found":          {result: refusal("revocation_pending"), answer: http.StatusNotFound},
		"conflict":           {result: refusal("revocation_pending"), answer: http.StatusConflict},
		"server error":       {result: refusal("revocation_pending"), answer: http.StatusInternalServerError, resultKept: true},
		"succeeded": {result: state.CommandResult{CommandID: "c-1", Status: protocol.CommandSucceeded, Type: command.TypeUninstall,
			Result: json.RawMessage(`{"accepted":true}`)}},
		"failed other command": {result: state.CommandResult{CommandID: "c-1", Status: protocol.CommandFailed,
			Type: command.TypeRotateAdminPassword, Result: json.RawMessage(`{"reason":"revocation_pending"}`)}},
	} {
		t.Run(name, func(t *testing.T) {
			a, _, g := uninstallAgentGW(t)
			a.st.ExecutedCommands = map[string]time.Time{"c-1": time.Now()}
			a.st.CommandResults = []state.CommandResult{tc.result}
			g.ResultFail = tc.answer
			a.postResults(context.Background())
			if _, kept := a.st.ExecutedCommands["c-1"]; kept == tc.forgotten {
				t.Fatalf("executed %v, forgotten want %v", a.st.ExecutedCommands, tc.forgotten)
			}
			if kept := len(a.st.CommandResults) == 1; kept != tc.resultKept {
				t.Fatalf("results %+v, kept want %v", a.st.CommandResults, tc.resultKept)
			}
			if st, _ := state.Load(a.d.Layout.State()); tc.forgotten && st.ExecutedCommands["c-1"] != (time.Time{}) {
				t.Fatalf("forgotten ID still persisted: %v", st.ExecutedCommands)
			}
		})
	}
}

// TestRefusalNeverMarksPendingReported (plan M17 amendment y decision 4): a failed result with the command ID of the
// pending uninstall never marks it reported, so the removal does not start on it.
func TestRefusalNeverMarksPendingReported(t *testing.T) {
	a, launched := uninstallAgent(t)
	if s, _ := a.uninstallCommand(context.Background(), uninstallCmd(`{"mode":"leave"}`)); s != protocol.CommandSucceeded {
		t.Fatal(s)
	}
	a.st.CommandResults = []state.CommandResult{{CommandID: "c-un", Status: protocol.CommandFailed, Type: command.TypeUninstall,
		Result: json.RawMessage(`{"accepted":false,"reason":"revocation_pending"}`)}}
	a.postResults(context.Background())
	a.launchUninstall(context.Background())
	if a.st.PendingUninstall == nil || a.st.PendingUninstall.Reported || len(*launched) != 0 {
		t.Fatalf("pending %+v, launched %v", a.st.PendingUninstall, *launched)
	}
}

// TestFailedDisarmRetried (plan M17 amendment y decision 4): a delete_self_lock that cannot remove the token reports
// remove_failed; once the server accepted that, the next check-in that serves the disarm runs it again and deletes
// the token.
func TestFailedDisarmRetried(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores the read-only directory")
	}
	a, _, g := uninstallAgentGW(t)
	a.current = &bundle.Bundle{Keys: testgw.CommandKeys()}
	token := a.d.Layout.Join(selfLockFile)
	if err := fsutil.WriteFile(token, []byte("self-lock-token"), 0o600, 0o700); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(token)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	const id = "0190f000-0000-7000-8000-0000000000d1"
	c := testCommand(id, command.TypeDeleteSelfLock, time.Now().UTC().Truncate(time.Second))
	env := testgw.SignedCommand(t, c)

	retryCheckin(a, env)
	if res := g.Results[id]; res.Status != protocol.CommandFailed || string(res.Result) != `{"reason":"remove_failed"}` {
		t.Fatalf("first disarm: %s %s", res.Status, res.Result)
	}
	if _, kept := a.st.ExecutedCommands[id]; kept {
		t.Fatal("the failed disarm's ID was kept")
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	retryCheckin(a, env)
	if res := g.Results[id]; res.Status != protocol.CommandSucceeded {
		t.Fatalf("retried disarm: %s %s", res.Status, res.Result)
	}
	if _, err := os.Stat(token); !os.IsNotExist(err) {
		t.Fatalf("self-lock token after the retry: %v", err)
	}
	if _, kept := a.st.ExecutedCommands[id]; !kept {
		t.Fatal("the succeeded disarm's ID was forgotten")
	}
}

// TestOldResultEntryWithoutType (plan M17 amendment y decision 4): a result an agent before amendment y saved has no
// type; it loads, is posted, and its command ID is never forgotten, even for a refusal that would be retried now.
func TestOldResultEntryWithoutType(t *testing.T) {
	a, _, g := uninstallAgentGW(t)
	if err := state.Save(a.d.Layout.State(), a.st); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(a.d.Layout.State())
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	doc["executed_commands"] = map[string]any{"c-old": time.Now().UTC().Format(time.RFC3339)}
	doc["command_results"] = []any{map[string]any{"command_id": "c-old", "status": "failed",
		"result": map[string]any{"accepted": false, "reason": "revocation_pending"}}}
	if raw, err = json.Marshal(doc); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a.d.Layout.State(), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if a.st, err = state.Load(a.d.Layout.State()); err != nil || len(a.st.CommandResults) != 1 || a.st.CommandResults[0].Type != "" {
		t.Fatalf("load: %v %+v", err, a.st.CommandResults)
	}
	a.postResults(context.Background())
	if res, ok := g.Results["c-old"]; !ok || res.Status != protocol.CommandFailed {
		t.Fatalf("old result not posted: %+v", g.Results)
	}
	if _, kept := a.st.ExecutedCommands["c-old"]; !kept || len(a.st.CommandResults) != 0 {
		t.Fatalf("executed %v, results %+v", a.st.ExecutedCommands, a.st.CommandResults)
	}
}
