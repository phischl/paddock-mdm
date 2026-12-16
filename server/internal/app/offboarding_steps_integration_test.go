package app_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/domain/audit"
	"github.com/phischl/paddock-mdm/server/internal/domain/offboarding"
	"github.com/phischl/paddock-mdm/server/internal/ports"
	"github.com/phischl/paddock-mdm/server/internal/problem"
)

// slicedJob is the deletion with a clock that moves 10 s at every reading: inside a round (a far deadline), every
// resumable step yields after exactly one unit of work.
func (w *offboardWorld) slicedJob() *app.Offboarding {
	var mu sync.Mutex
	clock := time.Now()
	return w.job().WithClock(func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		clock = clock.Add(10 * time.Second)
		return clock
	})
}

// unit runs one call of the current step inside a round and returns its error; a tombstone-style wait for older
// transactions is passed and the call repeated.
func (w *offboardWorld) unit(t *testing.T, job *app.Offboarding) error {
	t.Helper()
	for range 50 {
		done, err := job.AdvanceWithin(context.Background(), w.org, time.Now().Add(24*time.Hour))
		if done {
			t.Fatal("the deletion completed in a single step call")
		}
		if !errors.Is(err, app.ErrOffboardingWaiting) {
			return err
		}
		w.passCutoff(t)
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("the step keeps waiting for older transactions")
	return nil
}

// expectYield runs one unit and fails unless the step yields, staying current.
func (w *offboardWorld) expectYield(t *testing.T, job *app.Offboarding, step string) {
	t.Helper()
	if err := w.unit(t, job); !isYield(err, step) {
		t.Fatalf("step %s: %v, want its yield", step, err)
	}
	if _, cur, code := w.state(t); cur != step || code != "" {
		t.Fatalf("after a yield at %s with %q, want %s", cur, code, step)
	}
}

// expectCompleted runs one unit and fails unless the step completes with organization.deletion_step_completed count
// want; it returns the event's params.
func (w *offboardWorld) expectCompleted(t *testing.T, job *app.Offboarding, step string, want int) map[string]any {
	t.Helper()
	if err := w.unit(t, job); err != nil {
		t.Fatalf("last unit of %s: %v", step, err)
	}
	next, _ := offboarding.Next(step)
	if _, cur, _ := w.state(t); cur != next {
		t.Fatalf("at %s after the last unit of %s, want %s", cur, step, next)
	}
	if c := w.cursor(t); c != "" {
		t.Fatalf("cursor %q after the step completed", c)
	}
	for _, ev := range w.stepEvents(t, audit.CodeOrganizationDeletionStepCompleted) {
		if ev.Params["step"] == step {
			if ev.Params["count"] != float64(want) {
				t.Fatalf("%s completed with count %v, want %d", step, ev.Params["count"], want)
			}
			return ev.Params
		}
	}
	t.Fatalf("no completion event of %s", step)
	return nil
}

// cursor is the stored resume position of the current step; "" for NULL.
func (w *offboardWorld) cursor(t *testing.T) string {
	t.Helper()
	var c *string
	if err := w.super.QueryRow(context.Background(), "SELECT offboarding_cursor FROM organization WHERE id = $1", w.org).Scan(&c); err != nil {
		t.Fatal(err)
	}
	if c == nil {
		return ""
	}
	return *c
}

// stored is the count of step stored on the organization.
func (w *offboardWorld) stored(t *testing.T, step string) int {
	t.Helper()
	return w.count(t, "SELECT coalesce((offboarding_counts ->> $2)::int, 0) FROM organization WHERE id = $1", w.org, step)
}

// TestOffboardingDevicesStepPages (PDK-1087 AC3, plan M17 amendment 2026-11-16 s points 1.1–1.3): 1 200 devices to
// hand over take the reissue as the first unit and 3 pages of 500 after it, each yielding at the slice and resuming at
// its cursor, also in a new job as after a worker crash. The reissue runs once: a disarm removed after it is not issued
// again, and its counts do not grow. A page repeated because its stored cursor was lost adds no record and no count.
// offboarded_device holds 1 200 rows, and the completion event reports 1 200.
func TestOffboardingDevicesStepPages(t *testing.T) {
	w := newOffboardWorld(t)
	job := w.job()
	t.Cleanup(func() { w.exec(t, "DELETE FROM offboarded_device WHERE organization_id = $1", w.org) })
	handed := `SELECT count(*) FROM device WHERE organization_id = $1 AND uninstalled_at IS NULL
		AND state NOT IN ('pending', 'retired', 'rejected')`
	w.exec(t, `INSERT INTO device (id, organization_id, hostname, state)
		SELECT gen_random_uuid(), $1, 'page-' || g || '-' || left(gen_random_uuid()::text, 8), 'active'
		FROM generate_series(1, $2::int) g`, w.org, 1200-w.count(t, handed, w.org))
	if n := w.count(t, handed, w.org); n != 1200 {
		t.Fatalf("%d devices to hand over, want 1200", n)
	}
	w.requestDueWithDevices(t, job)
	w.advanceTo(t, job, offboarding.StepDevices)
	records := func() int {
		return w.count(t, "SELECT count(*) FROM offboarded_device WHERE organization_id = $1", w.org)
	}

	sliced := w.slicedJob()
	w.expectYield(t, sliced, offboarding.StepDevices)
	if c := w.cursor(t); c != uuid.Nil.String() || records() != 0 {
		t.Fatalf("after the reissue: cursor %q, %d records; want the nil UUID and none", c, records())
	}
	reissued, disarms := w.stored(t, "devices.uninstalls_reissued"), w.stored(t, "devices.disarms_issued")
	var probe uuid.UUID
	if err := w.super.QueryRow(context.Background(), `SELECT device_id FROM device_command WHERE organization_id = $1
		AND type = 'delete_self_lock' ORDER BY device_id DESC LIMIT 1`, w.org).Scan(&probe); err != nil {
		t.Fatalf("no disarm issued by the reissue: %v", err)
	}
	w.exec(t, "DELETE FROM device_command WHERE device_id = $1 AND type = 'delete_self_lock'", probe)

	w.expectYield(t, sliced, offboarding.StepDevices)
	first := w.cursor(t)
	if records() != 500 || w.stored(t, offboarding.StepDevices) != 500 {
		t.Fatalf("after page 1: %d records, %d stored; want 500", records(), w.stored(t, offboarding.StepDevices))
	}
	restarted := w.slicedJob()
	w.expectYield(t, restarted, offboarding.StepDevices)
	if records() != 1000 || w.stored(t, offboarding.StepDevices) != 1000 || w.cursor(t) <= first {
		t.Fatalf("after page 2 in a new job: %d records, %d stored, cursor %s after %s", records(),
			w.stored(t, offboarding.StepDevices), w.cursor(t), first)
	}
	second := w.cursor(t)
	w.exec(t, "UPDATE organization SET offboarding_cursor = $2 WHERE id = $1", w.org, first)
	w.expectYield(t, restarted, offboarding.StepDevices)
	if records() != 1000 || w.stored(t, offboarding.StepDevices) != 1000 || w.cursor(t) != second {
		t.Fatalf("a repeated page 2: %d records, %d stored, cursor %s; want 1000, 1000 and %s", records(),
			w.stored(t, offboarding.StepDevices), w.cursor(t), second)
	}
	params := w.expectCompleted(t, restarted, offboarding.StepDevices, 1200)
	if records() != 1200 {
		t.Fatalf("%d offboarded devices, want 1200", records())
	}
	if n := w.count(t, "SELECT count(*) FROM device_command WHERE device_id = $1 AND type = 'delete_self_lock'", probe); n != 0 {
		t.Fatalf("the removed disarm was issued again (%d): the reissue ran more than once", n)
	}
	if params["uninstalls_reissued"] != float64(reissued) || params["disarms_issued"] != float64(disarms) || disarms < 1200 {
		t.Fatalf("completion params %v; want the reissue's counts %d and %d of its one run", params, reissued, disarms)
	}
}

// TestOffboardingHandOverOneCachePutPerPage (plan M17 amendment z-2 point 2): 1 200 devices to hand over reach the
// cache in exactly one PutOffboardedDevices call per page, of 500, 500 and 200 devices, each after that page's live
// keys were freed.
func TestOffboardingHandOverOneCachePutPerPage(t *testing.T) {
	w := newOffboardWorld(t)
	job := w.job()
	t.Cleanup(func() { w.exec(t, "DELETE FROM offboarded_device WHERE organization_id = $1", w.org) })
	handed := `SELECT count(*) FROM device WHERE organization_id = $1 AND uninstalled_at IS NULL
		AND state NOT IN ('pending', 'retired', 'rejected')`
	w.exec(t, `INSERT INTO device (id, organization_id, hostname, state)
		SELECT gen_random_uuid(), $1, 'put-' || g || '-' || left(gen_random_uuid()::text, 8), 'active'
		FROM generate_series(1, $2::int) g`, w.org, 1200-w.count(t, handed, w.org))
	w.requestDueWithDevices(t, job)
	w.advanceTo(t, job, offboarding.StepDevices)
	w.cache.order, w.cache.puts = nil, nil
	next, _ := offboarding.Next(offboarding.StepDevices)
	w.advanceTo(t, job, next)

	if !slices.Equal(w.cache.puts, []int{500, 500, 200}) {
		t.Fatalf("PutOffboardedDevices calls of %v devices, want [500 500 200]", w.cache.puts)
	}
	var want []string
	for _, n := range w.cache.puts {
		want = append(want, "free")
		for range n {
			want = append(want, "put")
		}
	}
	if !slices.Equal(w.cache.order, want) {
		t.Fatalf("cache calls in another order than one free and then the page's puts per page")
	}
}

// deletionLog keeps the attributes of every log record whose message starts with "organization deletion".
type deletionLog struct {
	slog.Handler
	mu      *sync.Mutex
	records *[]map[string]slog.Value
}

func (h deletionLog) Handle(ctx context.Context, r slog.Record) error {
	if strings.HasPrefix(r.Message, "organization deletion") {
		attrs := map[string]slog.Value{"msg": slog.StringValue(r.Message)}
		r.Attrs(func(a slog.Attr) bool {
			attrs[a.Key] = a.Value
			return true
		})
		h.mu.Lock()
		*h.records = append(*h.records, attrs)
		h.mu.Unlock()
	}
	return h.Handler.Handle(ctx, r)
}

func (h deletionLog) WithAttrs(as []slog.Attr) slog.Handler {
	return deletionLog{Handler: h.Handler.WithAttrs(as), mu: h.mu, records: h.records}
}

func (h deletionLog) WithGroup(name string) slog.Handler {
	return deletionLog{Handler: h.Handler.WithGroup(name), mu: h.mu, records: h.records}
}

// TestOffboardingDevicesStepFinishedLine (plan M17 amendment z-2 point 3): a step devices of 1 200 devices that yields
// after the reissue and after each of its first two pages logs one line per page and, at its end, exactly one
// "organization deletion step devices finished" line with yields 3, the reissue's duration, and a remainder that is
// the step's duration minus the reissue and the sum of list, free, sign, cache and record of the three page lines.
func TestOffboardingDevicesStepFinishedLine(t *testing.T) {
	w := newOffboardWorld(t)
	job := w.job()
	t.Cleanup(func() { w.exec(t, "DELETE FROM offboarded_device WHERE organization_id = $1", w.org) })
	handed := `SELECT count(*) FROM device WHERE organization_id = $1 AND uninstalled_at IS NULL
		AND state NOT IN ('pending', 'retired', 'rejected')`
	w.exec(t, `INSERT INTO device (id, organization_id, hostname, state)
		SELECT gen_random_uuid(), $1, 'fin-' || g || '-' || left(gen_random_uuid()::text, 8), 'active'
		FROM generate_series(1, $2::int) g`, w.org, 1200-w.count(t, handed, w.org))
	w.requestDueWithDevices(t, job)
	w.advanceTo(t, job, offboarding.StepDevices)

	var records []map[string]slog.Value
	previous := slog.Default()
	slog.SetDefault(slog.New(deletionLog{Handler: slog.NewTextHandler(os.Stderr, nil), mu: &sync.Mutex{}, records: &records}))
	defer slog.SetDefault(previous)
	sliced := w.slicedJob()
	for range 3 {
		w.expectYield(t, sliced, offboarding.StepDevices)
	}
	w.expectCompleted(t, sliced, offboarding.StepDevices, 1200)
	slog.SetDefault(previous)

	var pages time.Duration
	var pageLines, finished int
	var reissue time.Duration
	var line map[string]slog.Value
	for _, r := range records {
		switch r["msg"].String() {
		case "organization deletion handed over a page of devices":
			pageLines++
			for _, k := range []string{"list", "free", "sign", "cache", "record"} {
				pages += r[k].Duration()
			}
		case "organization deletion issued the disarms and uninstalls":
			reissue = r["duration"].Duration()
		case "organization deletion step devices finished":
			finished++
			line = r
		}
	}
	if pageLines != 3 || finished != 1 {
		t.Fatalf("%d page lines and %d finished lines, want 3 and 1", pageLines, finished)
	}
	if line["organization"].Any() != w.org || line["yields"].Int64() != 3 || line["resumed"].Bool() {
		t.Fatalf("finished line %v; want the organization, yields 3, resumed false", line)
	}
	duration, got := line["duration"].Duration(), line["reissue"].Duration()
	if got < reissue || got > duration {
		t.Fatalf("reissue %s; want at least the reissue line's %s and at most the duration %s", got, reissue, duration)
	}
	if rem := line["remainder"].Duration(); rem != duration-got-pages {
		t.Fatalf("remainder %s, want duration %s - reissue %s - pages %s = %s", rem, duration, got, pages, duration-got-pages)
	}
}

// TestOffboardingDevicesStepTwentyThousandDevices (plan M17 amendment z-3, ADR 0055 amendment 2026-12-08 (6)): the
// whole step devices for 20 000 devices under stale statistics reads at most 3 000 000 rows of table device. With the
// checks against device instead of device_org_key (goose 164 and earlier) the reissue's checks each read the
// organization's rows, about 200 million in the step; the bound is the regression guard and independent of the
// host's load. The wall time is logged and only fails far above the measured 2 s.
func TestOffboardingDevicesStepTwentyThousandDevices(t *testing.T) {
	if testing.Short() {
		t.Skip("seeds 40 000 devices")
	}
	const devices, maxReads = 20000, 3000000
	w := newOffboardWorld(t)
	t.Cleanup(func() {
		w.exec(t, "DELETE FROM offboarded_device WHERE organization_id = $1", w.org)
		for _, table := range []string{"device", "organization_login_settings", "organization_privacy_settings",
			"organization_patch_sla"} {
			w.exec(t, "DELETE FROM "+table+" WHERE organization_id IN (SELECT id FROM organization WHERE slug LIKE 'ost-%')")
		}
		w.exec(t, "DELETE FROM organization WHERE slug LIKE 'ost-%'")
		w.exec(t, "ALTER TABLE device RESET (autovacuum_enabled)")
		w.exec(t, "ANALYZE device")
	})
	// Autoanalyze would record the large organization within a minute (ADR 0055 decision 17) and hide the stale
	// statistics under test; the later tests of the shared database get current statistics back in the cleanup.
	w.exec(t, "ALTER TABLE device SET (autovacuum_enabled = false)")
	w.exec(t, "INSERT INTO organization (id, slug, name, status) SELECT uuidv7(), 'ost-' || g, 'ost-' || g, 'active' "+
		"FROM generate_series(1, $1::int) g", devices)
	w.exec(t, "INSERT INTO device (id, organization_id, hostname, state) SELECT uuidv7(), id, 'one', 'active' "+
		"FROM organization WHERE slug LIKE 'ost-%'")
	w.exec(t, "ANALYZE device")
	handed := `SELECT count(*) FROM device WHERE organization_id = $1 AND uninstalled_at IS NULL
		AND state NOT IN ('pending', 'retired', 'rejected')`
	w.exec(t, `WITH d AS (INSERT INTO device (id, organization_id, hostname, state)
			SELECT uuidv7(), $1, 'big-' || g, 'active' FROM generate_series(1, $2::int) g RETURNING id, organization_id, hostname),
		s AS (INSERT INTO device_status (device_id, organization_id) SELECT id, organization_id FROM d),
		k AS (INSERT INTO device_identity_key (key_id, organization_id, device_id, public_key, key_protection, status)
			SELECT 'k-' || id, organization_id, id, '\x01', 'file', 'active' FROM d)
		INSERT INTO bundle (device_id, version, organization_id, content_sha256, envelope_sha256, object_key, schema_version)
		SELECT id, 1, organization_id, sha256(id::text::bytea), sha256(id::text::bytea), 'k', 2 FROM d`,
		w.org, devices-w.count(t, handed, w.org))
	if n := w.count(t, handed, w.org); n != devices {
		t.Fatalf("%d devices to hand over, want %d", n, devices)
	}
	job := w.job()
	w.requestDueWithDevices(t, job)
	w.advanceTo(t, job, offboarding.StepDevices)

	reads := w.deviceReads(t)
	start := time.Now()
	for {
		_, err := job.Advance(context.Background(), w.org)
		switch {
		case errors.Is(err, app.ErrOffboardingWaiting):
			w.passCutoff(t)
			time.Sleep(50 * time.Millisecond)
		case err != nil && !isYield(err, offboarding.StepDevices):
			t.Fatalf("Advance: %v", err)
		}
		if _, cur, _ := w.state(t); cur != offboarding.StepDevices {
			break
		}
		if time.Since(start) > 10*time.Minute {
			t.Fatal("the step devices did not complete within 10 minutes")
		}
	}
	elapsed := time.Since(start)
	stepReads := w.settledDeviceReads(t, reads, devices)
	t.Logf("step devices for %d devices under stale statistics: %s (measured 1.83 s), %d device rows read (measured 1 720 041)",
		devices, elapsed, stepReads)
	if n := w.count(t, "SELECT count(*) FROM offboarded_device WHERE organization_id = $1", w.org); n != devices {
		t.Fatalf("%d offboarded devices, want %d", n, devices)
	}
	if stepReads > maxReads {
		t.Errorf("device rows read in the step: %d, want at most %d", stepReads, maxReads)
	}
	if elapsed > time.Minute {
		t.Errorf("the step devices took %s, ceiling 60 s", elapsed)
	}
}

// settledDeviceReads is awaitDeviceReads that also waits until the count stops growing: every session of the step
// reports its statistics when it goes idle, and a count taken before the last of them would understate the step.
func (d deletionWorld) settledDeviceReads(t *testing.T, since, least int64) int64 {
	t.Helper()
	n := d.awaitDeviceReads(t, since, least)
	deadline := time.Now().Add(time.Minute)
	for time.Now().Before(deadline) {
		time.Sleep(1500 * time.Millisecond)
		m := d.deviceReads(t) - since
		if m == n {
			return n
		}
		n = m
	}
	t.Fatalf("the device rows read keep growing: %d", n)
	return 0
}

// TestOffboardingFleetStepPages (PDK-1087 AC3): 450 Fleet hosts take 3 pages of at most 200, resumed at the last host
// of the stored page; a host two devices reference is listed and deleted once.
func TestOffboardingFleetStepPages(t *testing.T) {
	w := newOffboardWorld(t)
	job := w.job()
	w.exec(t, `WITH d AS (INSERT INTO device (id, organization_id, hostname, state)
		SELECT gen_random_uuid(), $1, 'fleet-' || g, 'retired' FROM generate_series(1, 450) g RETURNING id, hostname)
		INSERT INTO device_inventory_ref (device_id, organization_id, external_id)
		SELECT id, $1, CASE WHEN hostname IN ('fleet-1', 'fleet-2') THEN 'fl-shared' ELSE 'fl-' || hostname END FROM d`, w.org)
	w.requestDue(t, job)
	w.advanceTo(t, job, offboarding.StepFleet)
	hosts := 449 + 1

	sliced := w.slicedJob()
	w.expectYield(t, sliced, offboarding.StepFleet)
	if len(w.fleet.deleted) != 200 || w.stored(t, offboarding.StepFleet) != 200 || w.cursor(t) != w.fleet.deleted[199] {
		t.Fatalf("after page 1: %d deleted, %d stored, cursor %q", len(w.fleet.deleted), w.stored(t, offboarding.StepFleet), w.cursor(t))
	}
	w.expectYield(t, w.slicedJob(), offboarding.StepFleet)
	w.expectCompleted(t, sliced, offboarding.StepFleet, hosts)
	seen := map[string]int{}
	for _, h := range w.fleet.deleted {
		seen[h]++
	}
	if len(w.fleet.deleted) != hosts || len(seen) != hosts || seen["fl-shared"] != 1 {
		t.Fatalf("%d deletions of %d hosts (shared host %d times), want %d once each", len(w.fleet.deleted), len(seen),
			seen["fl-shared"], hosts)
	}
	if !w.fleet.hosts["host-"+w.otherDevice.String()] {
		t.Fatal("the other organization's host was deleted")
	}
}

// addFleetRefs gives the organization one retired device per reference, each with that inventory reference.
func (w *offboardWorld) addFleetRefs(t *testing.T, refs ...string) {
	t.Helper()
	w.exec(t, `WITH d AS (INSERT INTO device (id, organization_id, hostname, state)
		SELECT gen_random_uuid(), $1, 'ref-' || r, 'retired' FROM unnest($2::text[]) r RETURNING id, hostname)
		INSERT INTO device_inventory_ref (device_id, organization_id, external_id) SELECT id, $1, substr(hostname, 5) FROM d`,
		w.org, refs)
}

// fleetAttempt runs the step fleet once and returns the error code it fails with ("" when it did not fail).
func (w *offboardWorld) fleetAttempt(t *testing.T, job *app.Offboarding) string {
	t.Helper()
	_, err := job.Advance(context.Background(), w.org)
	var oe *app.OffboardingError
	if err != nil && !errors.As(err, &oe) {
		t.Fatalf("step fleet: %v", err)
	}
	if oe == nil {
		return ""
	}
	return oe.Code
}

// TestOffboardingFleetStepSkipsInvalidRef (PDK-1375 AC1, AC1b, plan M17 amendment 2026-12-15 ac decision 2): a
// reference that names no Fleet host is skipped and counted, and the step completes in one unit instead of retrying
// fleet_unavailable for ever; organization.deleted carries the same fleet_refs_invalid.
func TestOffboardingFleetStepSkipsInvalidRef(t *testing.T) {
	w := newOffboardWorld(t)
	job := w.job()
	w.addFleetRefs(t, "pc-invalid", "fx-valid")
	w.fleet.errs = map[string]error{"pc-invalid": fmt.Errorf("%w: %w: fleet: invalid host reference %q", problem.InvalidState,
		ports.ErrHostRefInvalid, "pc-invalid")}
	w.requestDue(t, job)
	w.advanceTo(t, job, offboarding.StepFleet)

	p := w.expectCompleted(t, w.slicedJob(), offboarding.StepFleet, 2)
	if p["fleet_refs_invalid"] != float64(1) {
		t.Fatalf("fleet_refs_invalid %v, want 1", p["fleet_refs_invalid"])
	}
	if codes := w.failedCodes(t); len(codes) != 0 {
		t.Fatalf("failure events %v, want none", codes)
	}
	w.advanceTo(t, job, "")
	ev := w.stepEvents(t, audit.CodeOrganizationDeleted)
	if len(ev) != 1 || ev[0].Params["fleet_refs_invalid"] != float64(1) || ev[0].Params["fleet_hosts_deleted"] != float64(2) {
		t.Fatalf("organization.deleted %+v", ev)
	}
}

// TestOffboardingFleetStepNoInvalidRef (PDK-1375 AC1b): without a skipped reference, fleet_refs_invalid is 0 and
// present in the step's completion and in organization.deleted.
func TestOffboardingFleetStepNoInvalidRef(t *testing.T) {
	w := newOffboardWorld(t)
	job := w.job()
	w.requestDue(t, job)
	w.advanceTo(t, job, offboarding.StepFleet)
	p := w.expectCompleted(t, job, offboarding.StepFleet, 1)
	if v, ok := p["fleet_refs_invalid"]; !ok || v != float64(0) {
		t.Fatalf("step fleet_refs_invalid %v (present %v), want 0", v, ok)
	}
	w.advanceTo(t, job, "")
	ev := w.stepEvents(t, audit.CodeOrganizationDeleted)
	if len(ev) != 1 {
		t.Fatalf("organization.deleted %+v", ev)
	}
	if v, ok := ev[0].Params["fleet_refs_invalid"]; !ok || v != float64(0) {
		t.Fatalf("organization.deleted fleet_refs_invalid %v (present %v), want 0", v, ok)
	}
}

// TestOffboardingFleetStepHostRefused (PDK-1375 AC2, AC3, AC4, decision 3): Fleet's refusal of a valid host fails the
// step with fleet_host_refused, recorded once over three attempts, and the host is not skipped; once Fleet no longer
// refuses, the step completes and counts every host once although the host before the refused one was deleted at
// every attempt.
func TestOffboardingFleetStepHostRefused(t *testing.T) {
	w := newOffboardWorld(t)
	job := w.job()
	w.addFleetRefs(t, "fx-a", "fx-refused")
	w.fleet.errs = map[string]error{"fx-refused": fmt.Errorf("%w: delete fleet host 7: HTTP 422", problem.InvalidState)}
	w.requestDue(t, job)
	w.advanceTo(t, job, offboarding.StepFleet)

	for i := range 3 {
		if code := w.fleetAttempt(t, job); code != offboarding.ErrorFleetHostRefused {
			t.Fatalf("attempt %d: code %q, want fleet_host_refused", i+1, code)
		}
	}
	if _, step, code := w.state(t); step != offboarding.StepFleet || code != offboarding.ErrorFleetHostRefused {
		t.Fatalf("at %s with %q, want fleet with fleet_host_refused", step, code)
	}
	if codes := w.failedCodes(t); len(codes) != 1 || codes[0] != offboarding.ErrorFleetHostRefused {
		t.Fatalf("failure events %v, want one fleet_host_refused", codes)
	}
	if slices.Contains(w.fleet.deleted, "fx-refused") {
		t.Fatal("the refused host was skipped as deleted")
	}

	w.fleet.errs = nil
	p := w.expectCompleted(t, job, offboarding.StepFleet, 3)
	if p["fleet_refs_invalid"] != float64(0) {
		t.Fatalf("fleet_refs_invalid %v, want 0", p["fleet_refs_invalid"])
	}
}

// TestOffboardingFleetStepUnavailable (PDK-1375 AC6): Fleet failing or unreachable still fails the step with
// fleet_unavailable.
func TestOffboardingFleetStepUnavailable(t *testing.T) {
	w := newOffboardWorld(t)
	job := w.job()
	w.fleet.errs = map[string]error{"host-" + w.device.String(): fmt.Errorf("%w: fleet: connection refused", problem.UpstreamUnavailable)}
	w.requestDue(t, job)
	w.advanceTo(t, job, offboarding.StepFleet)
	if code := w.fleetAttempt(t, job); code != offboarding.ErrorFleetUnavailable {
		t.Fatalf("code %q, want fleet_unavailable", code)
	}
}

// TestOffboardingFleetStepPageRetried (PDK-1375 AC4, decision 4): a failure on page 2 keeps page 1 stored with its
// position; the retried page counts no host twice, so the completion reports every host once.
func TestOffboardingFleetStepPageRetried(t *testing.T) {
	w := newOffboardWorld(t)
	job := w.job()
	refs := make([]string, 250)
	for i := range refs {
		refs[i] = fmt.Sprintf("fp-%03d", i+1)
	}
	w.addFleetRefs(t, refs...)
	w.fleet.errs = map[string]error{"fp-220": fmt.Errorf("%w: fleet: HTTP 503", problem.UpstreamUnavailable)}
	w.requestDue(t, job)
	w.advanceTo(t, job, offboarding.StepFleet)

	if code := w.fleetAttempt(t, job); code != offboarding.ErrorFleetUnavailable {
		t.Fatalf("code %q, want fleet_unavailable", code)
	}
	if c, n := w.cursor(t), w.stored(t, offboarding.StepFleet); c != "fp-200" || n != 200 {
		t.Fatalf("after the failure on page 2: cursor %q, %d stored; want fp-200, 200", c, n)
	}
	w.fleet.errs = nil
	w.expectCompleted(t, job, offboarding.StepFleet, 251)
}

// TestOffboardingFleetStepRepeatedFailureAfterSavedPage (PDK-1387): an attempt that starts with the stored code, saves
// a page, which clears it, and then fails with the same code stores the code in that attempt; the deletion records
// no second organization.deletion_step_failed for it.
func TestOffboardingFleetStepRepeatedFailureAfterSavedPage(t *testing.T) {
	w := newOffboardWorld(t)
	job := w.job()
	refs := make([]string, 450)
	for i := range refs {
		refs[i] = fmt.Sprintf("sp-%03d", i+1)
	}
	w.addFleetRefs(t, refs...)
	unavailable := fmt.Errorf("%w: fleet: HTTP 503", problem.UpstreamUnavailable)
	w.fleet.errs = map[string]error{"sp-220": unavailable}
	w.requestDue(t, job)
	w.advanceTo(t, job, offboarding.StepFleet)

	if code := w.fleetAttempt(t, job); code != offboarding.ErrorFleetUnavailable {
		t.Fatalf("code %q, want fleet_unavailable", code)
	}
	w.fleet.errs = map[string]error{"sp-420": unavailable}
	if code := w.fleetAttempt(t, job); code != offboarding.ErrorFleetUnavailable {
		t.Fatalf("code %q, want fleet_unavailable", code)
	}
	if n := w.stored(t, offboarding.StepFleet); n != 400 {
		t.Fatalf("%d hosts stored after the failure on page 3, want 400", n)
	}
	if _, _, code := w.state(t); code != offboarding.ErrorFleetUnavailable {
		t.Fatalf("stored code %q in the attempt that failed after a saved page, want fleet_unavailable", code)
	}
	if codes := w.failedCodes(t); len(codes) != 1 {
		t.Fatalf("failure events %v, want one", codes)
	}
}

// TestOffboardingObjectsStepYields (PDK-1087 AC3, amendment 2026-11-16 s point 1.4): a purge that stops at the slice
// makes the step store its count and yield; the next call lists again from the first prefix and the completion event
// reports every object once.
func TestOffboardingObjectsStepYields(t *testing.T) {
	w := newOffboardWorld(t)
	job := w.job()
	for i := range 25 {
		w.bundles.objects[fmt.Sprintf("org/%s/bulk/%02d", w.org, i)] = true
	}
	w.bundles.page, w.escrow.page = 10, 10
	w.requestDue(t, job)
	w.advanceTo(t, job, offboarding.StepObjects)

	sliced := w.slicedJob()
	w.expectYield(t, sliced, offboarding.StepObjects)
	if w.stored(t, offboarding.StepObjects) != 10 || w.cursor(t) != "" {
		t.Fatalf("after one page: %d stored, cursor %q", w.stored(t, offboarding.StepObjects), w.cursor(t))
	}
	w.expectYield(t, w.slicedJob(), offboarding.StepObjects)
	w.expectCompleted(t, sliced, offboarding.StepObjects, 2+25+1+1)
	if len(w.bundles.objects) != 2 || len(w.escrow.objects) != 1 {
		t.Fatalf("objects left: bundles %v, escrow %v", w.bundles.objects, w.escrow.objects)
	}
}

// TestOffboardingValkeyStepPages (PDK-1087 AC3): the devices' keys go in pages of 2 000 devices, resumed after the
// stored device; only the last, shorter page carries the organization's token hashes and escrow IDs, and the
// completion event counts every key once.
func TestOffboardingValkeyStepPages(t *testing.T) {
	w := newOffboardWorld(t)
	job := w.job()
	w.exec(t, `INSERT INTO device (id, organization_id, hostname, state)
		SELECT gen_random_uuid(), $1, 'vk-' || g, 'retired' FROM generate_series(1, 4100) g`, w.org)
	w.exec(t, `INSERT INTO enrollment_token (id, organization_id, name, secret_sha256, auto_approve, max_uses, expires_at, created_by)
		VALUES (gen_random_uuid(), $1, 'pdk-1087', $2, false, 1, now() + interval '1 day', gen_random_uuid())`, w.org,
		[]byte(uuid.NewString()))
	devices := w.count(t, "SELECT count(*) FROM device WHERE organization_id = $1", w.org)
	w.cache.perDevice = true
	w.requestDue(t, job)
	w.advanceTo(t, job, offboarding.StepValkey)

	sliced := w.slicedJob()
	w.expectYield(t, sliced, offboarding.StepValkey)
	if w.stored(t, offboarding.StepValkey) != 6+2000 || w.cursor(t) == "" {
		t.Fatalf("after page 1: %d stored, cursor %q", w.stored(t, offboarding.StepValkey), w.cursor(t))
	}
	w.expectYield(t, w.slicedJob(), offboarding.StepValkey)
	w.expectCompleted(t, sliced, offboarding.StepValkey, 6+devices)
	calls := w.cache.calls
	if len(calls) != 3 || calls[0] != (valkeyCall{devices: 2000}) || calls[1] != (valkeyCall{devices: 2000}) ||
		calls[2] != (valkeyCall{devices: devices - 4000, refs: true}) {
		t.Fatalf("DeleteOrganization calls %+v, want two full pages and a last one with the token hashes", calls)
	}
}

// failedEvents are the organization.deletion_step_failed events of the organization with their error codes.
func (w *offboardWorld) failedCodes(t *testing.T) []string {
	t.Helper()
	var codes []string
	for _, ev := range w.stepEvents(t, audit.CodeOrganizationDeletionStepFailed) {
		codes = append(codes, ev.Params["error_code"].(string))
	}
	return codes
}

// TestOffboardingFailureRecordedOncePerCode (PDK-1087 AC4, main §32, amendment 2026-11-16 s point 3): a unit failing
// after two stored units keeps their count. The same code after intermediate progress, which cleared the stored code,
// records no second organization.deletion_step_failed; A → B → A records two events. An organization whose code the
// migration's backfill counted as recorded records nothing more for it.
func TestOffboardingFailureRecordedOncePerCode(t *testing.T) {
	w := newOffboardWorld(t)
	job := w.job()
	for i := range 30 {
		w.bundles.objects[fmt.Sprintf("org/%s/bulk/%02d", w.org, i)] = true
	}
	w.bundles.page = 10
	w.requestDue(t, job)
	w.advanceTo(t, job, offboarding.StepObjects)
	sliced := w.slicedJob()
	w.expectYield(t, sliced, offboarding.StepObjects)
	w.expectYield(t, sliced, offboarding.StepObjects)

	down := errors.New("connection refused")
	w.bundles.err = down
	var oe *app.OffboardingError
	if err := w.unit(t, sliced); !errors.As(err, &oe) || oe.Code != offboarding.ErrorObjectStoreUnavailable {
		t.Fatalf("unit with the store down: %v", err)
	}
	if n := w.stored(t, offboarding.StepObjects); n != 20 {
		t.Fatalf("%d objects stored after two units and a failure, want 20", n)
	}
	if codes := w.failedCodes(t); len(codes) != 1 || codes[0] != offboarding.ErrorObjectStoreUnavailable {
		t.Fatalf("failure events %v", codes)
	}

	w.bundles.err = nil
	w.expectYield(t, sliced, offboarding.StepObjects)
	w.bundles.err = down
	if err := w.unit(t, sliced); err == nil {
		t.Fatal("the unit succeeded with the store down")
	}
	if _, _, code := w.state(t); code != offboarding.ErrorObjectStoreUnavailable {
		t.Fatalf("stored code %q, want the gauge's object_store_unavailable", code)
	}
	if codes := w.failedCodes(t); len(codes) != 1 {
		t.Fatalf("failure events %v after the same code came back after progress, want still one", codes)
	}

	w.bundles.err = nil
	w.escrow.retain["org/"+w.org.String()+"/devices/d/luks-header/1"] = true
	if _, err := job.Advance(context.Background(), w.org); !errors.As(err, &oe) || oe.Code != offboarding.ErrorObjectRetained {
		t.Fatalf("Advance with a retained version: %v", err)
	}
	w.escrow.err = down
	if _, err := job.Advance(context.Background(), w.org); !errors.As(err, &oe) || oe.Code != offboarding.ErrorObjectStoreUnavailable {
		t.Fatalf("Advance with escrow down: %v", err)
	}
	codes := w.failedCodes(t)
	if len(codes) != 2 || codes[1] != offboarding.ErrorObjectRetained {
		t.Fatalf("failure events %v after A → B → A, want 2", codes)
	}
	var recorded []string
	if err := w.super.QueryRow(context.Background(), "SELECT offboarding_failures_recorded FROM organization WHERE id = $1",
		w.org).Scan(&recorded); err != nil || len(recorded) != 2 {
		t.Fatalf("recorded codes %v, %v", recorded, err)
	}

	upgraded := newOffboardWorld(t)
	ujob := upgraded.job()
	upgraded.requestDue(t, ujob)
	upgraded.advanceTo(t, ujob, offboarding.StepObjects)
	upgraded.exec(t, `UPDATE organization SET offboarding_error_code = $2, offboarding_failures_recorded = ARRAY[$2]
		WHERE id = $1`, upgraded.org, offboarding.ErrorObjectStoreUnavailable)
	upgraded.bundles.err = down
	for range 2 {
		if _, err := ujob.Advance(context.Background(), upgraded.org); !errors.As(err, &oe) {
			t.Fatalf("Advance of the upgraded organization: %v", err)
		}
	}
	if codes := upgraded.failedCodes(t); len(codes) != 0 {
		t.Fatalf("failure events %v for a code the backfill counted as recorded", codes)
	}
}
