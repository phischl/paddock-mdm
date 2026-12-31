package app_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/phischl/paddock-mdm/server/internal/ingest"
	"github.com/phischl/paddock-mdm/server/internal/problem"
)

// TestCheckinStoresSecretsKey (plan M22 decision 17, PDK-1185 fix round 1): the first key a check-in reports is stored
// without an audit event and queues a recompile, so a device compiled without a key gets one with it; a different key
// replaces it with one device.secrets_key_changed carrying the 8-hex-character fingerprints only and one recompile. A
// quarantined device stores a new key the same way. The same key again, an older heartbeat, a key of the wrong size, a
// suspected clone's heartbeat and a retired or rejected device change nothing, and another organization's context
// finds no device.
func TestCheckinStoresSecretsKey(t *testing.T) {
	h := newReleaseHarness(t, true)
	org, dev := h.device(t)
	other, _ := h.device(t)
	ctx := context.Background()
	at := time.Now().UTC().Add(-time.Hour)
	beat := func(key []byte, mutate ...func(*ingest.Heartbeat)) {
		t.Helper()
		at = at.Add(time.Minute)
		hb := ingest.Heartbeat{DeviceID: dev, OrganizationID: org, ReceivedAt: at, SecretsPublicKey: key}
		for _, m := range mutate {
			m(&hb)
		}
		if err := h.reports.RecordSecretsKey(systemCtx(org), hb); err != nil {
			t.Fatal(err)
		}
	}
	stored := func() []byte {
		t.Helper()
		var key []byte
		if err := h.super.QueryRow(ctx, "SELECT secrets_public_key FROM device WHERE id = $1", dev).Scan(&key); err != nil {
			t.Fatal(err)
		}
		return key
	}
	count := func(query string, arg any) int {
		t.Helper()
		var n int
		if err := h.super.QueryRow(ctx, query, arg).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	events := func() int {
		return count("SELECT count(*) FROM action WHERE organization_id = $1 AND code = 'device.secrets_key_changed'", org)
	}
	recompiles := func() int {
		return count(`SELECT count(*) FROM outbox WHERE payload ->> 'scope' = 'device' AND payload ->> 'id' = $1`, dev.String())
	}
	expect := func(step string, key []byte, wantEvents, wantRecompiles int) {
		t.Helper()
		if got := stored(); !bytes.Equal(got, key) || events() != wantEvents || recompiles() != wantRecompiles {
			t.Fatalf("%s: stored %x, %d events, %d recompiles; want %x, %d, %d", step, got, events(), recompiles(), key,
				wantEvents, wantRecompiles)
		}
	}
	first, second, third := bytes.Repeat([]byte{0x11}, 32), bytes.Repeat([]byte{0x22}, 32), bytes.Repeat([]byte{0x33}, 32)
	setState := func(state string) {
		t.Helper()
		if _, err := h.super.Exec(ctx, "UPDATE device SET state = $2 WHERE id = $1", dev, state); err != nil {
			t.Fatal(err)
		}
	}

	beat(nil)
	expect("no key", nil, 0, 0)
	beat(first)
	expect("first key", first, 0, 1)
	beat(first)
	expect("same key", first, 0, 1)
	beat(second[:31])
	beat(append(bytes.Clone(second), 0x22))
	expect("wrong size", first, 0, 1)
	beat(second, func(hb *ingest.Heartbeat) { hb.CloneSuspected = true })
	expect("suspected clone", first, 0, 1)
	beat(second)
	expect("replaced key", second, 1, 2)
	beat(second)
	expect("replaced key again", second, 1, 2)
	beat(first, func(hb *ingest.Heartbeat) { hb.ReceivedAt = at.Add(-30 * time.Minute) })
	expect("older heartbeat", second, 1, 2)

	setState("quarantined")
	beat(third)
	expect("quarantined", third, 2, 3)
	for _, state := range []string{"retired", "rejected"} {
		setState(state)
		beat(first)
		expect(state, third, 2, 3)
	}
	setState("active")

	err := h.reports.RecordSecretsKey(systemCtx(other), ingest.Heartbeat{DeviceID: dev, OrganizationID: other,
		ReceivedAt: at.Add(time.Hour), SecretsPublicKey: first})
	if !errors.Is(err, problem.NotFound) {
		t.Fatalf("another organization: %v, want not_found", err)
	}
	expect("another organization", third, 2, 3)

	var params map[string]any
	var raw, target string
	if err := h.super.QueryRow(ctx, "SELECT params, params::text, target ->> 'id' FROM action WHERE organization_id = $1 AND code = 'device.secrets_key_changed' ORDER BY started_at, id LIMIT 1",
		org).Scan(&params, &raw, &target); err != nil {
		t.Fatal(err)
	}
	fingerprint := func(key []byte) string { sum := sha256.Sum256(key); return hex.EncodeToString(sum[:])[:8] }
	if len(params) != 2 || params["old_fingerprint"] != fingerprint(first) || params["new_fingerprint"] != fingerprint(second) ||
		target != dev.String() {
		t.Fatalf("params %v target %s", params, target)
	}
	for _, key := range [][]byte{first, second, third} {
		sum := sha256.Sum256(key)
		b, _ := json.Marshal(key)
		if strings.Contains(raw, hex.EncodeToString(key)) || strings.Contains(raw, strings.Trim(string(b), `"`)) ||
			strings.Contains(raw, hex.EncodeToString(sum[:])) {
			t.Fatalf("key material in params %s", raw)
		}
	}
}
