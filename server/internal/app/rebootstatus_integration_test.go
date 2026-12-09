package app_test

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/pkg/protocol"
	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/ingest"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
	"github.com/phischl/paddock-mdm/server/internal/principal"
	"github.com/phischl/paddock-mdm/server/internal/testsupport/pgtest"
)

type rebootRow struct {
	since, due *time.Time
	deferrals  *int32
}

func rebootRowOf(t *testing.T, h releaseHarness, dev uuid.UUID) rebootRow {
	t.Helper()
	var r rebootRow
	if err := h.super.QueryRow(context.Background(),
		"SELECT reboot_pending_since, reboot_due_at, reboot_deferrals_used FROM device_status WHERE device_id = $1", dev).
		Scan(&r.since, &r.due, &r.deferrals); err != nil {
		t.Fatal(err)
	}
	return r
}

func rebootNear(a *time.Time, b time.Time) bool { return a != nil && a.Sub(b).Abs() < time.Second }

// TestRecordStatusRebootColumns (PDK-1168, plan M20 decision 18): an agent without a reboot object that reports
// reboot_required gets the check-in's time as pending since and keeps it on later check-ins; the agent's own
// pending_since, due time and deferral count are stored; reboot_required false clears all three.
func TestRecordStatusRebootColumns(t *testing.T) {
	h := newReleaseHarness(t, true)
	org, dev := h.device(t)
	at := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Microsecond)
	beat := func(health string) {
		t.Helper()
		at = at.Add(time.Hour)
		if err := h.reports.RecordStatus(systemCtx(org), ingest.Heartbeat{DeviceID: dev, OrganizationID: org, ReceivedAt: at,
			Health: json.RawMessage(health)}); err != nil {
			t.Fatal(err)
		}
	}

	beat(`{}`)
	if r := rebootRowOf(t, h, dev); r.since != nil || r.due != nil || r.deferrals != nil {
		t.Fatalf("nothing pending: %+v", r)
	}
	beat(`{"reboot_required":true}`)
	first := at
	if r := rebootRowOf(t, h, dev); !rebootNear(r.since, first) || r.due != nil || r.deferrals != nil {
		t.Fatalf("without a reboot object: %+v, want since %s", r, first)
	}
	beat(`{"reboot_required":true}`)
	if r := rebootRowOf(t, h, dev); !rebootNear(r.since, first) {
		t.Fatalf("a later check-in moved pending since to %v", r.since)
	}

	pending := first.Add(-3 * time.Hour).UTC()
	due := at.Add(24 * time.Hour).UTC()
	object, _ := json.Marshal(map[string]any{"reboot_required": true, "reboot": protocol.RebootStatus{
		PendingSince: pending, DueAt: &due, DeferralsUsed: 2, State: "scheduled"}})
	beat(string(object))
	if r := rebootRowOf(t, h, dev); !rebootNear(r.since, pending) || !rebootNear(r.due, due) || r.deferrals == nil || *r.deferrals != 2 {
		t.Fatalf("with a reboot object: %+v", r)
	}

	beat(`{"reboot_required":true}`)
	if r := rebootRowOf(t, h, dev); !rebootNear(r.since, pending) || r.due != nil || r.deferrals != nil {
		t.Fatalf("object gone, still required: %+v", r)
	}

	beat(`{"reboot_required":true,"reboot":{"pending_since":"not a time","deferrals_used":"x"}}`)
	if r := rebootRowOf(t, h, dev); !rebootNear(r.since, pending) || r.due != nil || r.deferrals != nil {
		t.Fatalf("a malformed reboot object cleared or moved the pending restart: %+v", r)
	}

	beat(string(object))
	beat(`{"reboot_required":false}`)
	if r := rebootRowOf(t, h, dev); r.since != nil || r.due != nil || r.deferrals != nil {
		t.Fatalf("reboot_required false: %+v", r)
	}
	beat(`{"reboot_required":false,"reboot":{"pending_since":"2026-01-01T00:00:00Z","deferrals_used":1,"state":"pending"}}`)
	if r := rebootRowOf(t, h, dev); r.since != nil || r.deferrals != nil {
		t.Fatalf("an object without reboot_required is ignored: %+v", r)
	}
}

// TestRebootDeviceList (PDK-1168, plan M20 decision 19): the filter reboot_pending selects the devices that wait for a
// restart and sorts the oldest first; false selects the others; the row carries the three fields.
func TestRebootDeviceList(t *testing.T) {
	h := newReleaseHarness(t, true)
	ctx := context.Background()
	org, older := h.device(t)
	newer, idle := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	for _, d := range []uuid.UUID{newer, idle} {
		if _, err := h.super.Exec(ctx, "INSERT INTO device (id, organization_id, hostname, state) VALUES ($1, $2, 'h', 'active')", d, org); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC()
	beat := func(dev uuid.UUID, health string) {
		t.Helper()
		if err := h.reports.RecordStatus(systemCtx(org), ingest.Heartbeat{DeviceID: dev, OrganizationID: org, ReceivedAt: now,
			Health: json.RawMessage(health)}); err != nil {
			t.Fatal(err)
		}
	}
	at := func(d time.Duration) string { return now.Add(-d).Format(time.RFC3339) }
	beat(older, `{"reboot_required":true,"reboot":{"pending_since":"`+at(72*time.Hour)+`","deferrals_used":1,"state":"pending"}}`)
	beat(newer, `{"reboot_required":true,"reboot":{"pending_since":"`+at(2*time.Hour)+`","deferrals_used":0,"state":"pending"}}`)
	beat(idle, `{}`)

	pool, err := db.NewOrgPool(ctx, pgtest.SharedPaddock(t).API, db.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	devices := app.NewDevices(nil, pool, nil)
	auditor := roleCtx(org, principal.RoleOrgAuditor)
	ids := func(sort string, pending bool) []uuid.UUID {
		t.Helper()
		res, err := devices.List(auditor, app.DeviceQuery{Page: app.ListPage{Sort: sort, Limit: 10}, RebootPending: &pending})
		if err != nil {
			t.Fatal(err)
		}
		var out []uuid.UUID
		for _, it := range res.Items {
			out = append(out, it.Device.ID)
		}
		return out
	}
	if got := ids("reboot_pending_since", true); !slices.Equal(got, []uuid.UUID{older, newer}) {
		t.Fatalf("pending, oldest first = %v", got)
	}
	if got := ids("-reboot_pending_since", true); !slices.Equal(got, []uuid.UUID{newer, older}) {
		t.Fatalf("pending, newest first = %v", got)
	}
	if got := ids("hostname", false); !slices.Equal(got, []uuid.UUID{idle}) {
		t.Fatalf("not pending = %v", got)
	}
	all, err := devices.List(auditor, app.DeviceQuery{Page: app.ListPage{Sort: "-reboot_pending_since", Limit: 10}})
	if err != nil || len(all.Items) != 3 || all.Items[2].Device.ID != idle {
		t.Fatalf("a device without a pending restart sorts last in both directions: %+v, %v", all, err)
	}
	row := all.Items[1]
	if row.RebootDeferralsUsed == nil || *row.RebootDeferralsUsed != 1 || !rebootNear(row.RebootPendingSince, now.Add(-72*time.Hour)) {
		t.Fatalf("row fields %+v", row)
	}
}

// TestRebootOverdueAttention (PDK-1168, plan M20 decision 20): a device pending longer than its resolved deadline is
// listed with the days pending. The deadline is the largest of the device's group overrides, else the organization's,
// else 7; a device pending for less, a device that is not pending and another organization's device are not listed.
func TestRebootOverdueAttention(t *testing.T) {
	h := newReleaseHarness(t, true)
	ctx := context.Background()
	org, plain := h.device(t)
	grouped, shortOnly, fresh := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	for _, d := range []uuid.UUID{grouped, shortOnly, fresh} {
		if _, err := h.super.Exec(ctx, "INSERT INTO device (id, organization_id, hostname, state) VALUES ($1, $2, 'h', 'active')", d, org); err != nil {
			t.Fatal(err)
		}
	}
	otherOrg, foreign := h.device(t)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.super.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	pendingFor := func(org, dev uuid.UUID, d time.Duration) {
		t.Helper()
		exec(`INSERT INTO device_status (device_id, organization_id, last_contact_at, reboot_pending_since) VALUES ($1, $2, now(), $3)`,
			dev, org, time.Now().Add(-d))
	}
	short, long := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	for g, days := range map[uuid.UUID]int{short: 3, long: 14} {
		exec(`INSERT INTO device_group (id, organization_id, name) VALUES ($1, $2, $3)`, g, org, g.String())
		exec(`INSERT INTO device_group_reboot_policy (device_group_id, organization_id, mode, notify_after_days, deadline_days, max_deferrals, deferral_hours)
			VALUES ($1, $2, 'enforce', 1, $3, 3, 24)`, g, org, days)
	}
	for _, m := range [][2]uuid.UUID{{grouped, short}, {grouped, long}, {shortOnly, short}} {
		exec(`INSERT INTO device_group_member (organization_id, device_group_id, device_id) VALUES ($1, $2, $3)`, org, m[1], m[0])
	}
	pendingFor(org, plain, 8*24*time.Hour)    // no group, no settings row: 7 days, overdue
	pendingFor(org, grouped, 10*24*time.Hour) // overrides 3 and 14: 14 days, not yet
	pendingFor(org, shortOnly, 4*24*time.Hour)
	pendingFor(org, fresh, 6*24*time.Hour) // no group: 7 days, not yet
	pendingFor(otherOrg, foreign, 30*24*time.Hour)

	pool, err := db.NewOrgPool(ctx, pgtest.SharedPaddock(t).API, db.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	overdue := func() map[uuid.UUID]string {
		t.Helper()
		res, err := app.NewAttention(pool).List(roleCtx(org, principal.RoleOrgAuditor), app.AttentionQuery{
			Page: app.ListPage{Sort: "kind", Limit: 50}, Kinds: []string{"reboot_overdue"}})
		if err != nil {
			t.Fatal(err)
		}
		out := map[uuid.UUID]string{}
		for _, it := range res.Items {
			out[it.DeviceID] = it.Detail
		}
		return out
	}
	if got := overdue(); len(got) != 2 || got[plain] != "8" || got[shortOnly] != "4" {
		t.Fatalf("overdue %v, want the plain device after 7 and the short-group device after 3 days", got)
	}
	exec(`UPDATE device_status SET reboot_pending_since = now() - interval '15 days' WHERE device_id = $1`, grouped)
	if got := overdue(); got[grouped] != "15" {
		t.Fatalf("the device in two groups after 15 days (deadline 14): %v", got)
	}
	exec(`INSERT INTO organization_reboot_settings (organization_id, mode, notify_after_days, deadline_days) VALUES ($1, 'notify', 1, 5)`, org)
	if got := overdue(); got[fresh] != "6" {
		t.Fatalf("the organization's deadline 5 applies without group overrides: %v", got)
	}
	exec(`UPDATE device_status SET reboot_pending_since = NULL WHERE device_id = $1`, plain)
	if _, ok := overdue()[plain]; ok {
		t.Fatal("a device that is not pending is listed")
	}
}

// TestRebootEventsRecorded (PDK-1168, plan M20 decision 21): the three reboot events become audit events with the
// device as actor and the documented params.
func TestRebootEventsRecorded(t *testing.T) {
	h := newReleaseHarness(t, true)
	org, dev := h.device(t)
	now := time.Now().UTC()
	ev := func(seq int64, typ, data string) protocol.Event {
		return protocol.Event{EventSeq: seq, Type: typ, OccurredAt: now, Data: json.RawMessage(data)}
	}
	if err := h.reports.RecordEvents(systemCtx(org), dev, now, []protocol.Event{
		ev(1, protocol.EventRebootDeferred, `{"deferrals_used":2,"max_deferrals":3}`),
		ev(2, protocol.EventRebootPerformed, `{"pending_since":"2026-12-01T08:00:00Z","deferrals_used":2}`),
		ev(3, protocol.EventRebootFailed, `{"reason":"inhibited"}`),
	}); err != nil {
		t.Fatal(err)
	}
	if err := h.reports.RecordEvents(systemCtx(org), dev, now, []protocol.Event{ev(1, protocol.EventRebootDeferred, `{"deferrals_used":2,"max_deferrals":3}`)}); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := h.super.QueryRow(context.Background(), `SELECT count(*) FROM action WHERE organization_id = $1 AND code LIKE 'device.reboot_%'`, org).Scan(&n); err != nil || n != 3 {
		t.Fatalf("%d audit rows for three events, one of them replayed (%v)", n, err)
	}
	rows, err := h.super.Query(context.Background(),
		`SELECT code, actor ->> 'type', params::text FROM action WHERE organization_id = $1 AND code LIKE 'device.reboot_%' ORDER BY code`, org)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	got := map[string]map[string]any{}
	for rows.Next() {
		var code, actor, params string
		if err := rows.Scan(&code, &actor, &params); err != nil {
			t.Fatal(err)
		}
		if actor != "device" {
			t.Errorf("%s actor %s", code, actor)
		}
		p := map[string]any{}
		_ = json.Unmarshal([]byte(params), &p)
		got[code] = p
	}
	if len(got) != 3 || got["device.reboot_deferred"]["deferrals_used"] != float64(2) || got["device.reboot_deferred"]["max_deferrals"] != float64(3) ||
		got["device.reboot_performed"]["pending_since"] != "2026-12-01T08:00:00Z" || got["device.reboot_failed"]["reason"] != "inhibited" {
		t.Fatalf("events %v", got)
	}
}
