package app_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/pkg/protocol"
)

// TestNetworkGuardAttention (plan M22 decision 63): network.profile_disabled is audited with the device as actor, kept
// as the device's network_state and lists the device under attention as network_profile_disabled, with the event's
// time as since and the profile ID as detail, for its own organization only; a newer network.profile_enabled ends the
// condition, and an older event delivered late does not bring it back.
func TestNetworkGuardAttention(t *testing.T) {
	h := newReleaseHarness(t, true)
	org, device := h.device(t)
	otherOrg, _ := h.device(t)
	ctx := context.Background()
	const profile = "30000000-0000-4000-8000-000000000004"
	at := time.Date(2026, 12, 16, 8, 0, 0, 0, time.UTC)
	record := func(seq int64, typ string, occurred time.Time, data string) {
		t.Helper()
		if fresh, err := h.reports.RecordEvent(systemCtx(org), device, protocol.Event{EventSeq: seq, Type: typ, OccurredAt: occurred,
			Data: json.RawMessage(data)}); err != nil || !fresh {
			t.Fatalf("event %d: fresh %v, %v", seq, fresh, err)
		}
	}
	attention := func(org uuid.UUID) []attentionRow {
		t.Helper()
		tx, err := h.super.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		rows, err := readAttention(ctx, t, tx, org, "attention_condition WHERE kind = 'network_profile_disabled'")
		if err != nil {
			t.Fatal(err)
		}
		return rows
	}

	record(1, protocol.EventNetworkProfileDisabled, at, `{"profile_id":"`+profile+`","reason":"server_unreachable","hold_seconds":300}`)
	rows := attention(org)
	if len(rows) != 1 || rows[0].Device != device.String() || rows[0].Detail != profile || !rows[0].Since.Equal(at) ||
		rows[0].ID != "network_profile_disabled:"+device.String() {
		t.Fatalf("attention %v", rows)
	}
	if rows := attention(otherOrg); len(rows) != 0 {
		t.Fatalf("another organization sees %v", rows)
	}
	var actor, params string
	if err := h.super.QueryRow(ctx, `SELECT actor->>'type' || ':' || (actor->>'id'), params::text FROM action
		WHERE organization_id = $1 AND code = 'device.network_profile_disabled'`, org).Scan(&actor, &params); err != nil {
		t.Fatal(err)
	}
	var p map[string]any
	if err := json.Unmarshal([]byte(params), &p); err != nil {
		t.Fatal(err)
	}
	if actor != "device:"+device.String() || p["profile_id"] != profile || p["reason"] != "server_unreachable" || p["hold_seconds"] != float64(300) {
		t.Fatalf("audit %s %s", actor, params)
	}

	record(3, protocol.EventNetworkProfileEnabled, at.Add(10*time.Minute), `{"profile_id":"`+profile+`","reason":"connected"}`)
	if rows := attention(org); len(rows) != 0 {
		t.Fatalf("attention after network.profile_enabled: %v", rows)
	}
	record(2, protocol.EventNetworkProfileDisabled, at.Add(5*time.Minute), `{"profile_id":"`+profile+`","reason":"server_unreachable","hold_seconds":300}`)
	if rows := attention(org); len(rows) != 0 {
		t.Fatalf("an older event brought the condition back: %v", rows)
	}
	var n int
	if err := h.super.QueryRow(ctx, "SELECT count(*) FROM action WHERE organization_id = $1 AND code LIKE 'device.network_profile_%'", org).Scan(&n); err != nil || n != 3 {
		t.Fatalf("%d audit events (%v), want 3", n, err)
	}
}

