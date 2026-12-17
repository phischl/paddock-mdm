package app_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/pkg/protocol"
)

// TestNetworkGuardAttention (plan M22 decisions 63 and 101 point 5): the guard's events are audited with the device as
// actor and kept per WireGuard profile in network_state. The device is listed under attention as
// network_profile_disabled, for its own organization only, while any profile's newest event is
// network.profile_disabled: detail is their number, since the earliest of their times. An older event of a profile
// does not replace its newer one and an event of one profile leaves another's value alone. An event naming no
// WireGuard profile of the organization, or enabling a profile without a value, is audited but not stored.
func TestNetworkGuardAttention(t *testing.T) {
	h := newReleaseHarness(t, true)
	org, device := h.device(t)
	otherOrg, _ := h.device(t)
	ctx := context.Background()
	profileA, profileB, foreign := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	for i, p := range []struct {
		id, org uuid.UUID
	}{{profileA, org}, {profileB, org}, {foreign, otherOrg}} {
		if _, err := h.super.Exec(ctx, `INSERT INTO network_wireguard_profile (id, organization_id, name, address_pool, peer_public_key,
			peer_endpoint, peer_allowed_ips) VALUES ($1, $2, $3, '10.20.0.0/16', 'k', 'vpn.example.com:51820', '{10.20.0.0/16}')`,
			p.id, p.org, "vpn"+string(rune('a'+i))); err != nil {
			t.Fatal(err)
		}
	}
	at := time.Date(2026, 12, 16, 8, 0, 0, 0, time.UTC)
	seq := int64(0)
	record := func(typ string, profile uuid.UUID, occurred time.Time) {
		t.Helper()
		seq++
		data := `{"profile_id":"` + profile.String() + `","reason":"server_unreachable","hold_seconds":300}`
		if typ == protocol.EventNetworkProfileEnabled {
			data = `{"profile_id":"` + profile.String() + `","reason":"connected"}`
		}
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
	state := func() map[string]struct {
		Type string `json:"type"`
	} {
		t.Helper()
		var raw []byte
		if err := h.super.QueryRow(ctx, "SELECT coalesce((SELECT network_state FROM device_status WHERE device_id = $1), '{}')", device).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		out := map[string]struct {
			Type string `json:"type"`
		}{}
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	record(protocol.EventNetworkProfileEnabled, profileA, at.Add(-time.Hour))
	record(protocol.EventNetworkProfileDisabled, foreign, at)
	if s := state(); len(s) != 0 {
		t.Fatalf("unknown profiles stored: %v", s)
	}
	record(protocol.EventNetworkProfileDisabled, profileA, at)
	record(protocol.EventNetworkProfileDisabled, profileB, at.Add(5*time.Minute))
	rows := attention(org)
	if len(rows) != 1 || rows[0].Device != device.String() || rows[0].Detail != "2" || !rows[0].Since.Equal(at) ||
		rows[0].ID != "network_profile_disabled:"+device.String() {
		t.Fatalf("attention %v", rows)
	}
	if rows := attention(otherOrg); len(rows) != 0 {
		t.Fatalf("another organization sees %v", rows)
	}
	var actor, params string
	if err := h.super.QueryRow(ctx, `SELECT actor->>'type' || ':' || (actor->>'id'), params::text FROM action
		WHERE organization_id = $1 AND code = 'device.network_profile_disabled' AND params->>'profile_id' = $2`, org, profileA.String()).Scan(&actor, &params); err != nil {
		t.Fatal(err)
	}
	var p map[string]any
	if err := json.Unmarshal([]byte(params), &p); err != nil {
		t.Fatal(err)
	}
	if actor != "device:"+device.String() || p["reason"] != "server_unreachable" || p["hold_seconds"] != float64(300) {
		t.Fatalf("audit %s %s", actor, params)
	}

	record(protocol.EventNetworkProfileEnabled, profileA, at.Add(10*time.Minute))
	rows = attention(org)
	if len(rows) != 1 || rows[0].Detail != "1" || !rows[0].Since.Equal(at.Add(5*time.Minute)) {
		t.Fatalf("attention after A enabled %v", rows)
	}
	record(protocol.EventNetworkProfileDisabled, profileA, at.Add(7*time.Minute))
	if s := state(); s[profileA.String()].Type != protocol.EventNetworkProfileEnabled || s[profileB.String()].Type != protocol.EventNetworkProfileDisabled {
		t.Fatalf("an older event replaced a newer one or touched another profile: %v", s)
	}
	record(protocol.EventNetworkProfileEnabled, profileB, at.Add(20*time.Minute))
	if rows := attention(org); len(rows) != 0 {
		t.Fatalf("attention after every profile was enabled: %v", rows)
	}
	var n int
	if err := h.super.QueryRow(ctx, "SELECT count(*) FROM action WHERE organization_id = $1 AND code LIKE 'device.network_profile_%'", org).Scan(&n); err != nil || n != int(seq) {
		t.Fatalf("%d audit events (%v), want %d", n, err, seq)
	}
}
