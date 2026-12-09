package device_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/phischl/paddock-mdm/pkg/command"
	"github.com/phischl/paddock-mdm/pkg/protocol"
	"github.com/phischl/paddock-mdm/server/internal/devicecache"
	"github.com/phischl/paddock-mdm/server/internal/platform/mq"
)

// offboardedFailures reads paddock_gateway_offboarded_command_failures_total{type,reason} from the default registry.
func offboardedFailures(t *testing.T, typ, reason string) float64 {
	t.Helper()
	families, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range families {
		if f.GetName() != "paddock_gateway_offboarded_command_failures_total" {
			continue
		}
		for _, m := range f.GetMetric() {
			labels := map[string]string{}
			for _, l := range m.GetLabel() {
				labels[l.GetName()] = l.GetValue()
			}
			if labels["type"] == typ && labels["reason"] == reason {
				return m.GetCounter().GetValue()
			}
		}
	}
	return 0
}

// TestOffboardedFailedResultNotClaimed (plan M17 amendment y decisions 3 and 5, PDK-1147): a failed result of an
// offboarded device's uninstall or disarm is answered 202 without a claim and counted by type and reason, so the agent
// may retry and report succeeded later; a succeeded result is claimed as before, and a failed one after it is a
// conflict. A reason outside the closed set counts as other. Nothing is published.
func TestOffboardedFailedResultNotClaimed(t *testing.T) {
	e := newEnv(t, 0, 0)
	c := newClient(t)
	id := e.enrolled(c, devicecache.KeyOffboarded)
	ctx := context.Background()
	uninstall, disarm := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	for cmd, typ := range map[uuid.UUID]string{uninstall: command.TypeUninstall, disarm: command.TypeDeleteSelfLock} {
		if err := e.cache.PutCommand(ctx, id, cmd, devicecache.Command{ExpiresAt: e.now.Add(365 * 24 * time.Hour),
			Envelope: commandEnvelope(t, cmd, id, typ)}); err != nil {
			t.Fatal(err)
		}
	}
	post := func(cmd uuid.UUID, status, result string) result {
		return e.send(c, request{method: "POST", path: "/v1/commands/" + cmd.String() + "/result", device: id.String(),
			body: protocol.CommandResult{Status: status, Result: json.RawMessage(result)}})
	}
	claimed := func(cmd uuid.UUID) bool {
		t.Helper()
		_, _, ok, err := e.cache.Result(ctx, cmd)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	accepted := func(r result) {
		t.Helper()
		if r.status != http.StatusAccepted || r.header.Get("Cache-Control") != "no-store" {
			t.Fatalf("status %d, Cache-Control %q: %s", r.status, r.header.Get("Cache-Control"), r.body)
		}
	}
	counted := func(typ, reason string, before float64) {
		t.Helper()
		if got := offboardedFailures(t, typ, reason) - before; got != 1 {
			t.Fatalf("counter {%s, %s} rose by %v, want 1", typ, reason, got)
		}
	}
	published := len(e.pub.msgs[mq.ExchangeIngest])

	for range 2 {
		before := offboardedFailures(t, "uninstall", "revocation_pending")
		accepted(post(uninstall, "failed", `{"accepted":false,"reason":"revocation_pending"}`))
		counted("uninstall", "revocation_pending", before)
		if claimed(uninstall) {
			t.Fatal("a failed uninstall result was claimed")
		}
	}
	before := offboardedFailures(t, "uninstall", "other")
	accepted(post(uninstall, "failed", `{"reason":"something the device made up"}`))
	counted("uninstall", "other", before)

	accepted(post(uninstall, "succeeded", `{"accepted":true}`))
	if !claimed(uninstall) {
		t.Fatal("a succeeded uninstall result was not claimed")
	}
	accepted(post(uninstall, "succeeded", `{"accepted":true}`))
	before = offboardedFailures(t, "uninstall", "revocation_pending")
	e.expectProblem(post(uninstall, "failed", `{"accepted":false,"reason":"revocation_pending"}`), http.StatusConflict, "conflict")
	if got := offboardedFailures(t, "uninstall", "revocation_pending"); got != before {
		t.Fatal("a failed result after a claimed succeeded one was counted")
	}

	before = offboardedFailures(t, "delete_self_lock", "remove_failed")
	accepted(post(disarm, "failed", `{"reason":"remove_failed"}`))
	counted("delete_self_lock", "remove_failed", before)
	if claimed(disarm) {
		t.Fatal("a failed disarm result was claimed")
	}
	accepted(post(disarm, "succeeded", `{}`))
	if !claimed(disarm) {
		t.Fatal("a succeeded disarm result was not claimed")
	}
	if n := len(e.pub.msgs[mq.ExchangeIngest]) - published; n != 0 {
		t.Fatalf("the results published %d messages", n)
	}
}
