package app_test

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/server/internal/domain/audit"
	"github.com/phischl/paddock-mdm/server/internal/inventory"
	"github.com/phischl/paddock-mdm/server/internal/ports"
)

// name gives the device a binding with a host, as a current agent does.
func (h inventoryHarness) name(t *testing.T, org, dev uuid.UUID, host string) {
	t.Helper()
	if _, err := h.super.Exec(context.Background(), `INSERT INTO device_fleet_binding (device_id, organization_id, host_id, bound_at)
		VALUES ($1, $2, $3, now())`, dev, org, host); err != nil {
		t.Fatal(err)
	}
}

// sharedRound is one round of the watch, restricted to the test's devices: the database is shared with other tests.
func (h inventoryHarness) sharedRound(t *testing.T, now time.Time, mine ...uuid.UUID) {
	t.Helper()
	rows, err := h.sync.InventorySharedUUIDs(systemCtx(uuid.Nil))
	if err != nil {
		t.Fatal(err)
	}
	rows = slices.DeleteFunc(rows, func(d inventory.SharedDevice) bool { return !slices.Contains(mine, d.DeviceID) })
	for org, w := range inventory.DecideShared(rows, now) {
		if _, err := h.sync.ApplySharedWatch(systemCtx(org), w, now); err != nil {
			t.Fatal(err)
		}
	}
}

// episode opens a shared episode on each device directly, as an earlier round would have.
func (h inventoryHarness) episode(t *testing.T, dev ...uuid.UUID) {
	t.Helper()
	if _, err := h.super.Exec(context.Background(), "UPDATE device SET hardware_uuid_shared_since = now() WHERE id = ANY($1)", dev); err != nil {
		t.Fatal(err)
	}
}

// status sets the organization's status and refreshes the worker pool's gate, which would otherwise keep the old
// status for up to a second.
func (h inventoryHarness) status(t *testing.T, org uuid.UUID, status string) {
	t.Helper()
	if _, err := h.super.Exec(context.Background(), `UPDATE organization SET status = $2::text,
		deleted_at = CASE WHEN $2::text = 'deleted' THEN now() END WHERE id = $1`, org, status); err != nil {
		t.Fatal(err)
	}
	if err := h.org.RefreshOrganizationStatus(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func (h inventoryHarness) sharedEvents(t *testing.T, dev uuid.UUID) []map[string]any {
	t.Helper()
	rows, err := h.super.Query(context.Background(), `SELECT params FROM action WHERE code = 'device.tamper_hardware_uuid_shared'
		AND target ->> 'id' = $1`, dev.String())
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var raw []byte
		var p map[string]any
		if err := rows.Scan(&raw); err != nil || json.Unmarshal(raw, &p) != nil {
			t.Fatal(err)
		}
		out = append(out, p)
	}
	return out
}

func (h inventoryHarness) sharedFindings(t *testing.T, dev uuid.UUID) int {
	return h.count(t, `SELECT count(*) FROM finding WHERE device_id = $1 AND kind = 'tamper'
		AND code = 'device.tamper_hardware_uuid_shared' AND subject = '' AND closed_at IS NULL`, dev)
}

func (h inventoryHarness) affected(t *testing.T, dev ...uuid.UUID) map[uuid.UUID]bool {
	t.Helper()
	rows, err := h.sync.InventorySharedUUIDs(systemCtx(uuid.Nil))
	if err != nil {
		t.Fatal(err)
	}
	out := map[uuid.UUID]bool{}
	for _, r := range rows {
		if slices.Contains(dev, r.DeviceID) {
			out[r.DeviceID] = r.Affected
		}
	}
	return out
}

// TestInventorySharedUUIDs (plan M5a amendments 2026-12-08 g and h, G-2 and H-3 decision 3): holders of one hardware
// UUID, compared case-insensitively and across organizations, are affected unless they named their host; retired and
// pending devices and empty UUIDs do not count; a device of a deleting or deleted organization is never returned but
// still makes the other a member of a shared group; a suspended organization is evaluated as any other.
func TestInventorySharedUUIDs(t *testing.T) {
	h := newInventoryHarness(t)
	hw := uuid.NewString()
	_, a := h.device(t, uuid.Nil, hw, "active")
	_, b := h.device(t, uuid.Nil, strings.ToUpper(hw), "quarantined")
	if got := h.affected(t, a, b); !got[a] || !got[b] {
		t.Fatalf("pair across organizations: %v", got)
	}

	hw3 := uuid.NewString()
	org3, c1 := h.device(t, uuid.Nil, hw3, "active")
	_, c2 := h.device(t, org3, hw3, "active")
	_, c3 := h.device(t, org3, hw3, "active")
	if got := h.affected(t, c1, c2, c3); !got[c1] || !got[c2] || !got[c3] {
		t.Fatalf("three in one organization: %v", got)
	}

	hwN := uuid.NewString()
	orgN, named := h.device(t, uuid.Nil, hwN, "active")
	_, unnamed := h.device(t, uuid.Nil, hwN, "active")
	h.name(t, orgN, named, "7")
	if got := h.affected(t, named, unnamed); got[named] || !got[unnamed] {
		t.Fatalf("named and unnamed: %v", got)
	}

	hwR := uuid.NewString()
	_, alone := h.device(t, uuid.Nil, hwR, "active")
	_, retired := h.device(t, uuid.Nil, hwR, "retired")
	_, pending := h.device(t, uuid.Nil, hwR, "pending")
	if got := h.affected(t, alone, retired, pending); len(got) != 0 {
		t.Fatalf("retired and pending devices count: %v", got)
	}

	_, empty1 := h.device(t, uuid.Nil, "", "active")
	_, empty2 := h.device(t, uuid.Nil, "", "active")
	if got := h.affected(t, empty1, empty2); len(got) != 0 {
		t.Fatalf("empty UUIDs match: %v", got)
	}

	hwD := uuid.NewString()
	orgD, deleting := h.device(t, uuid.Nil, hwD, "active")
	_, other := h.device(t, uuid.Nil, hwD, "active")
	h.status(t, orgD, "deleting")
	if got := h.affected(t, deleting, other); len(got) != 1 || !got[other] {
		t.Fatalf("deleting organization: %v", got)
	}

	hwX := uuid.NewString()
	orgX, gone := h.device(t, uuid.Nil, hwX, "active")
	_, peer := h.device(t, uuid.Nil, hwX, "active")
	h.episode(t, gone)
	h.status(t, orgX, "deleted")
	if got := h.affected(t, gone, peer); len(got) != 1 || !got[peer] {
		t.Fatalf("episode in a deleted organization: %v", got)
	}

	hwS := uuid.NewString()
	orgS, held := h.device(t, uuid.Nil, hwS, "active")
	_, mate := h.device(t, uuid.Nil, hwS, "active")
	_, lone := h.device(t, orgS, uuid.NewString(), "active")
	h.episode(t, held, lone)
	h.status(t, orgS, "suspended")
	if got := h.affected(t, held, mate, lone); len(got) != 3 || !got[held] || !got[mate] || got[lone] {
		t.Fatalf("episodes in a suspended organization: %v", got)
	}
	var cols string
	if err := h.super.QueryRow(context.Background(), `SELECT array_to_string(proargnames, ',') FROM pg_proc
		WHERE proname = 'paddock_inventory_shared_uuids'`).Scan(&cols); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(cols, "count") || strings.Contains(cols, "size") || strings.Contains(cols, "devices") {
		t.Fatalf("the function returns a group size: %s", cols)
	}
}

// TestSharedUUIDReportedOncePerEpisode: after the confirmation window, each affected device gets one event with the
// only param shared_since and one tamper finding in its own organization; retiring one device ends the other's episode
// without an event, and a later duplicate is reported again.
func TestSharedUUIDReportedOncePerEpisode(t *testing.T) {
	h := newInventoryHarness(t)
	hw := uuid.NewString()
	orgA, a := h.device(t, uuid.Nil, hw, "active")
	orgB, b := h.device(t, uuid.Nil, hw, "active")
	t0 := time.Now().UTC().Truncate(time.Microsecond)

	h.sharedRound(t, t0, a, b)
	h.sharedRound(t, t0.Add(inventory.HardwareUUIDSharedConfirm-time.Minute), a, b)
	if len(h.sharedEvents(t, a))+len(h.sharedEvents(t, b)) != 0 {
		t.Fatal("reported before the window")
	}
	due := t0.Add(inventory.HardwareUUIDSharedConfirm)
	for range 2 {
		h.sharedRound(t, due, a, b)
	}
	want := map[string]any{"shared_since": audit.Timestamp(t0).Format(time.RFC3339Nano)}
	for _, d := range []uuid.UUID{a, b} {
		if ev := h.sharedEvents(t, d); len(ev) != 1 || !maps.Equal(ev[0], want) {
			t.Fatalf("events of %s: %v, want one %v", d, ev, want)
		}
		if n := h.sharedFindings(t, d); n != 1 {
			t.Fatalf("%d findings", n)
		}
	}
	if n := h.count(t, "SELECT count(*) FROM action WHERE code = 'device.tamper_hardware_uuid_shared' AND target ->> 'id' = $1 AND organization_id = $2", a, orgA); n != 1 {
		t.Fatal("the event is not in the device's organization")
	}
	if n := h.count(t, "SELECT count(*) FROM action WHERE code = 'device.tamper_hardware_uuid_shared' AND target ->> 'id' = $1 AND organization_id = $2", b, orgB); n != 1 {
		t.Fatal("the event is not in the device's organization")
	}

	if _, err := h.super.Exec(context.Background(), "UPDATE device SET state = 'retired' WHERE id = $1", b); err != nil {
		t.Fatal(err)
	}
	h.sharedRound(t, due.Add(time.Minute), a, b)
	if n := h.count(t, "SELECT count(*) FROM device WHERE id = $1 AND hardware_uuid_shared_since IS NULL AND hardware_uuid_shared_reported_at IS NULL", a); n != 1 {
		t.Fatal("the episode was not ended")
	}
	if len(h.sharedEvents(t, a)) != 1 {
		t.Fatal("ending the episode recorded an event")
	}
	if h.sharedFindings(t, a) != 1 {
		t.Fatal("the finding does not stay open")
	}

	_, c := h.device(t, uuid.Nil, hw, "active")
	later := due.Add(2 * time.Hour)
	h.sharedRound(t, later, a, c)
	h.sharedRound(t, later.Add(inventory.HardwareUUIDSharedConfirm), a, c)
	if len(h.sharedEvents(t, a)) != 2 || len(h.sharedEvents(t, c)) != 1 {
		t.Fatalf("a new duplicate was not reported again: %d, %d", len(h.sharedEvents(t, a)), len(h.sharedEvents(t, c)))
	}
}

// TestSharedUUIDNamedEndsEpisode: naming the host before the window clears that member's episode without an event; the
// other member is reported at the window.
func TestSharedUUIDNamedEndsEpisode(t *testing.T) {
	h := newInventoryHarness(t)
	hw := uuid.NewString()
	orgA, a := h.device(t, uuid.Nil, hw, "active")
	_, b := h.device(t, uuid.Nil, hw, "active")
	t0 := time.Now().UTC().Truncate(time.Microsecond)
	h.sharedRound(t, t0, a, b)
	h.name(t, orgA, a, "5")
	h.sharedRound(t, t0.Add(10*time.Minute), a, b)
	if n := h.count(t, "SELECT count(*) FROM device WHERE id = $1 AND hardware_uuid_shared_since IS NULL", a); n != 1 {
		t.Fatal("the named member's episode was not cleared")
	}
	h.sharedRound(t, t0.Add(inventory.HardwareUUIDSharedConfirm), a, b)
	if len(h.sharedEvents(t, a)) != 0 || len(h.sharedEvents(t, b)) != 1 {
		t.Fatalf("events: named %d, other %d", len(h.sharedEvents(t, a)), len(h.sharedEvents(t, b)))
	}
}

// TestSharedUUIDBoundDuplicate (bound case): an unnamed device in B is reported although the group has a named member
// in A; A's device is never reported and keeps its stored inventory.
func TestSharedUUIDBoundDuplicate(t *testing.T) {
	h := newInventoryHarness(t)
	hw := uuid.NewString()
	orgA, named := h.device(t, uuid.Nil, hw, "active")
	orgB, dup := h.device(t, uuid.Nil, hw, "active")
	h.name(t, orgA, named, "5")
	if err := h.sync.StoreHost(systemCtx(orgA), named, "5", ports.HostInventory{}); err != nil {
		t.Fatal(err)
	}
	t0 := time.Now().UTC().Truncate(time.Microsecond)
	h.sharedRound(t, t0, named, dup)
	h.sharedRound(t, t0.Add(inventory.HardwareUUIDSharedConfirm), named, dup)
	want := map[string]any{"shared_since": audit.Timestamp(t0).Format(time.RFC3339Nano)}
	if ev := h.sharedEvents(t, dup); len(ev) != 1 || !maps.Equal(ev[0], want) {
		t.Fatalf("events of the duplicate: %v", ev)
	}
	if h.sharedFindings(t, dup) != 1 || h.count(t, "SELECT count(*) FROM action WHERE code = 'device.tamper_hardware_uuid_shared' AND organization_id = $1", orgB) != 1 {
		t.Fatal("the duplicate is not reported in its organization")
	}
	if len(h.sharedEvents(t, named)) != 0 || h.sharedFindings(t, named) != 0 {
		t.Fatal("the named device was reported")
	}
	if n := h.count(t, "SELECT count(*) FROM device_inventory_ref WHERE device_id = $1 AND external_id = '5'", named); n != 1 {
		t.Fatal("the named device lost its inventory")
	}
}

// TestSharedUUIDIsolation: the event and the finding of A's device are invisible to B's organization.
func TestSharedUUIDIsolation(t *testing.T) {
	h := newInventoryHarness(t)
	hw := uuid.NewString()
	orgA, a := h.device(t, uuid.Nil, hw, "active")
	orgB, b := h.device(t, uuid.Nil, hw, "active")
	t0 := time.Now().UTC().Truncate(time.Microsecond)
	h.sharedRound(t, t0, a, b)
	h.sharedRound(t, t0.Add(inventory.HardwareUUIDSharedConfirm), a, b)

	asOrg := func(org uuid.UUID, query string, args ...any) int {
		t.Helper()
		var n int
		tx, err := h.super.Begin(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(context.Background()) }()
		if _, err := tx.Exec(context.Background(), "SET LOCAL ROLE paddock_api"); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(context.Background(), "SELECT set_config('paddock.org_id', $1, true)", org.String()); err != nil {
			t.Fatal(err)
		}
		if err := tx.QueryRow(context.Background(), query, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for _, q := range []string{
		"SELECT count(*) FROM action WHERE code = 'device.tamper_hardware_uuid_shared' AND target ->> 'id' = $1",
		"SELECT count(*) FROM finding WHERE device_id::text = $1 AND code = 'device.tamper_hardware_uuid_shared'"} {
		if asOrg(orgA, q, a.String()) != 1 {
			t.Fatalf("own organization does not see its record: %s", q)
		}
		if n := asOrg(orgB, q, a.String()); n != 0 {
			t.Fatalf("organization B sees %d records of A's device: %s", n, q)
		}
	}
}

// TestSharedUUIDClearInDeletingOrganization (plan M5a amendment 2026-12-08 h, H-3 decision 3): once a member's
// organization is deleting, the round neither fails nor clears that device's episode (the offboarding deletes the row),
// and the other organization's member is still reported in the same round.
func TestSharedUUIDClearInDeletingOrganization(t *testing.T) {
	h := newInventoryHarness(t)
	hw := uuid.NewString()
	org, a := h.device(t, uuid.Nil, hw, "active")
	_, b := h.device(t, uuid.Nil, hw, "active")
	t0 := time.Now().UTC().Truncate(time.Microsecond)
	h.sharedRound(t, t0, a, b)
	h.status(t, org, "deleting")
	h.sharedRound(t, t0.Add(inventory.HardwareUUIDSharedConfirm), a, b)
	if n := h.count(t, "SELECT count(*) FROM device WHERE id = $1 AND hardware_uuid_shared_since = $2", a, t0); n != 1 {
		t.Fatal("the episode of the device of a deleting organization was touched")
	}
	if len(h.sharedEvents(t, a)) != 0 {
		t.Fatal("the device of a deleting organization was reported")
	}
	if len(h.sharedEvents(t, b)) != 1 || h.sharedFindings(t, b) != 1 {
		t.Fatal("the other organization's member was not reported in the same round")
	}
}

// TestSharedUUIDsIndexOnly (plan M5a amendment 2026-12-08 h, H-3 decision 5 and H-6): the watch can run without reading
// device as a whole. A small test database prefers table scans, so they are disabled; a body that still needs every row
// then reads device through a full index scan, which does not count as a table scan but fetches each non-holder.
func TestSharedUUIDsIndexOnly(t *testing.T) {
	h := newInventoryHarness(t)
	ctx := context.Background()
	tx, err := h.super.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	org := uuid.Must(uuid.NewV7())
	if _, err := tx.Exec(ctx, "INSERT INTO organization (id, slug, name, status) VALUES ($1, $2, 'I', 'active')", org, "i"+org.String()[24:]); err != nil {
		t.Fatal(err)
	}
	// The database is shared with other tests, whose devices the function may legitimately fetch as members or
	// episodes; the non-holders must outnumber them so that a full read still exceeds the bound.
	var existing int64
	if err := tx.QueryRow(ctx, "SELECT count(*) FROM device").Scan(&existing); err != nil {
		t.Fatal(err)
	}
	nonHolders := max(200, 2*existing)
	hw := uuid.NewString()
	var holders []uuid.UUID
	for range 3 {
		dev := uuid.Must(uuid.NewV7())
		holders = append(holders, dev)
		if _, err := tx.Exec(ctx, "INSERT INTO device (id, organization_id, hostname, state, hardware_uuid) VALUES ($1, $2, 'h', 'active', $3)",
			dev, org, hw); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO device (id, organization_id, hostname, state, hardware_uuid)
		SELECT gen_random_uuid(), $1, 'h', CASE WHEN i % 2 = 0 THEN 'retired' ELSE 'active' END,
		       CASE WHEN i % 2 = 0 THEN $2 ELSE '' END
		FROM generate_series(1, $3::bigint) i`, org, hw, nonHolders); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"SET LOCAL enable_seqscan = off", "SET LOCAL track_counts = on"} {
		if _, err := tx.Exec(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	reads := func() (seqScans, fetched int64) {
		t.Helper()
		if err := tx.QueryRow(ctx, `SELECT coalesce(seq_scan, 0), coalesce(idx_tup_fetch, 0) FROM pg_stat_xact_user_tables
			WHERE schemaname = 'public' AND relname = 'device'`).Scan(&seqScans, &fetched); err != nil {
			t.Fatal(err)
		}
		return seqScans, fetched
	}
	seqBefore, fetchBefore := reads()
	rows, err := tx.Query(ctx, "SELECT device_id, affected FROM paddock_inventory_shared_uuids()")
	if err != nil {
		t.Fatal(err)
	}
	affected := 0
	for rows.Next() {
		var dev uuid.UUID
		var a bool
		if err := rows.Scan(&dev, &a); err != nil {
			t.Fatal(err)
		}
		if a && slices.Contains(holders, dev) {
			affected++
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if affected != 3 {
		t.Fatalf("%d of the three holders affected", affected)
	}
	seqAfter, fetchAfter := reads()
	if seqAfter != seqBefore {
		t.Fatalf("the watch scanned device %d times", seqAfter-seqBefore)
	}
	if fetched := fetchAfter - fetchBefore; fetched >= nonHolders {
		t.Fatalf("the watch fetched %d rows of device, not below the %d non-holders", fetched, nonHolders)
	}
}
