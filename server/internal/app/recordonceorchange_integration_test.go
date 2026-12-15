package app_test

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/domain/audit"
	"github.com/phischl/paddock-mdm/server/internal/domain/statechange"
)

// TestRecordOnceOrChange (PDK-1185 fix round 2): a claim that records nothing writes its state changes and no action;
// one that queued a command or a revocation approval without recording fails and writes nothing, not even its own
// changes; a claim that records behaves as RecordOnceWith (one action, its state change).
func TestRecordOnceOrChange(t *testing.T) {
	h := newReleaseHarness(t, true)
	org, dev := h.device(t)
	ctx := context.Background()
	spec := app.ActionSpec{Code: audit.CodeDeviceSecretsKeyChanged, Target: &audit.Target{Type: "device", ID: dev.String()}}
	count := func(query string, args ...any) int {
		t.Helper()
		var n int
		if err := h.super.QueryRow(ctx, query, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	actions := func() int {
		return count("SELECT count(*) FROM action WHERE organization_id = $1 AND code = 'device.secrets_key_changed'", org)
	}
	changes := func() int {
		return count(`SELECT count(*) FROM outbox WHERE payload ->> 'scope' = 'device' AND payload ->> 'id' = $1`, dev.String())
	}
	seen := func() int { return count("SELECT count(*) FROM device_event_seen WHERE device_id = $1", dev) }
	seq := int64(0)
	run := func(fresh bool, queue func(rec app.Recorder)) (bool, error) {
		seq++
		return h.runner.RecordOnceOrChange(systemCtx(org), spec, func(ctx context.Context, q *pgstore.Queries, rec app.Recorder) (bool, error) {
			if _, err := q.InsertDeviceEventSeen(ctx, pgstore.InsertDeviceEventSeenParams{DeviceID: dev, EventSeq: seq, OrganizationID: org}); err != nil {
				return false, err
			}
			rec.StateChanged(statechange.ScopeDevice, dev)
			queue(rec)
			return fresh, nil
		})
	}

	recorded, err := run(false, func(app.Recorder) {})
	if err != nil || recorded || actions() != 0 || changes() != 1 || seen() != 1 {
		t.Fatalf("state change only: recorded %v, %v; %d actions, %d changes, %d claims", recorded, err, actions(), changes(), seen())
	}

	command, approval := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	for name, queue := range map[string]func(app.Recorder){
		"command":  func(rec app.Recorder) { rec.CommandIssued(command) },
		"approval": func(rec app.Recorder) { rec.RevocationApproved(approval) },
	} {
		recorded, err := run(false, queue)
		if err == nil || recorded {
			t.Fatalf("%s queued unrecorded: recorded %v, %v; want an error", name, recorded, err)
		}
		if actions() != 0 || changes() != 1 || seen() != 1 {
			t.Fatalf("%s queued unrecorded wrote %d actions, %d changes, %d claims", name, actions(), changes(), seen())
		}
	}
	if n := count("SELECT count(*) FROM outbox WHERE msg_id IN ($1, $2)", command.String(), "revocation:"+approval.String()); n != 0 {
		t.Fatalf("%d command or approval messages in the outbox", n)
	}

	recorded, err = run(true, func(app.Recorder) {})
	if err != nil || !recorded || actions() != 1 || changes() != 2 || seen() != 2 {
		t.Fatalf("recorded: %v, %v; %d actions, %d changes, %d claims", recorded, err, actions(), changes(), seen())
	}
}
