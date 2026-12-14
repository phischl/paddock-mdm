package worker

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/phischl/paddock-mdm/server/internal/inventory"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
	"github.com/phischl/paddock-mdm/server/internal/principal"
)

const sharedUUIDCode = "device.tamper_hardware_uuid_shared"

// TestInventoryRoundSharedUUIDs (plan M5a amendment 2026-12-08 g): the watch runs before the Fleet calls, so a round
// that fails there still starts the episode and reports it after the confirmation window; the gauge counts the
// devices of the open episode.
func TestInventoryRoundSharedUUIDs(t *testing.T) {
	r := newBindRig(t)
	hw := uuid.NewString()
	a, b := r.device(t, hw), r.device(t, hw)
	r.src.applyErr = errors.New("fleet unreachable")

	if err := r.inv.Round(r.sys); err == nil {
		t.Fatal("the round did not fail at Fleet")
	}
	if n := r.f.count(t, "SELECT count(*) FROM device WHERE id IN ($1, $2) AND hardware_uuid_shared_since IS NOT NULL", a, b); n != 2 {
		t.Fatalf("%d episodes started before the Fleet error", n)
	}
	if g := testutil.ToFloat64(metricHardwareUUIDShared); g < 2 {
		t.Fatalf("gauge %v, want at least 2", g)
	}

	r.clock = r.clock.Add(inventory.HardwareUUIDSharedConfirm)
	if err := r.inv.Round(r.sys); err == nil {
		t.Fatal("the round did not fail at Fleet")
	}
	for _, d := range []uuid.UUID{a, b} {
		if n := r.events(t, sharedUUIDCode, d); n != 1 {
			t.Fatalf("%d events of %s", n, d)
		}
	}
	if err := r.inv.Round(r.sys); err == nil || r.events(t, sharedUUIDCode, a) != 1 {
		t.Fatal("a reported device was reported again")
	}
}

// fakeShared returns the rows it holds and fails ApplySharedWatch for the organizations in errs.
type fakeShared struct {
	rows    []inventory.SharedDevice
	errs    map[uuid.UUID]error
	applied []uuid.UUID
}

func (f *fakeShared) InventorySharedUUIDs(context.Context) ([]inventory.SharedDevice, error) {
	return f.rows, nil
}

func (f *fakeShared) ApplySharedWatch(ctx context.Context, _ inventory.SharedWatch, _ time.Time) ([]uuid.UUID, error) {
	p, _ := principal.From(ctx)
	org := p.OrganizationID
	f.applied = append(f.applied, org)
	return nil, f.errs[org]
}

// TestInventoryRoundSharedUnavailableOrganization (plan M5a amendment 2026-12-08 h, H-3 decision 4): an organization
// that turned unavailable between the read and the write is skipped with one info line naming only that organization;
// the round goes on to the other organization and to the Fleet calls. Any other error still stops the round.
func TestInventoryRoundSharedUnavailableOrganization(t *testing.T) {
	r := newBindRig(t)
	gone, live := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	goneDev, liveDev := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	fake := &fakeShared{rows: []inventory.SharedDevice{
		{DeviceID: goneDev, OrganizationID: gone, Affected: true},
		{DeviceID: liveDev, OrganizationID: live, Affected: true}},
		errs: map[uuid.UUID]error{gone: db.OrganizationUnavailable(gone, "deleting")}}
	r.inv.shared = fake
	r.host(r.id(1), uuid.NewString(), true)

	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelInfo})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	if err := r.inv.Round(r.sys); err != nil {
		t.Fatalf("the round failed: %v", err)
	}
	if len(fake.applied) != 2 {
		t.Fatalf("applied to %v, want both organizations", fake.applied)
	}
	if r.src.policies == 0 {
		t.Fatal("the round did not reach ApplyPolicies")
	}
	var lines []string
	for _, l := range strings.Split(logs.String(), "\n") {
		if strings.Contains(l, "shared hardware UUID watch skips an unavailable organization") {
			lines = append(lines, l)
		}
	}
	if len(lines) != 1 || !strings.Contains(lines[0], "level=INFO") || !strings.Contains(lines[0], "organization_id="+gone.String()) {
		t.Fatalf("skip lines: %q", lines)
	}
	for _, other := range []string{goneDev.String(), live.String(), liveDev.String(), "deleting"} {
		if strings.Contains(lines[0], other) {
			t.Fatalf("the skip line names %s: %s", other, lines[0])
		}
	}
	if g := testutil.ToFloat64(metricHardwareUUIDShared); g != 1 {
		t.Fatalf("gauge %v, want only the available organization's device", g)
	}

	fake.errs = map[uuid.UUID]error{gone: errors.New("connection reset")}
	r.src.policies = 0
	if err := r.inv.Round(r.sys); err == nil {
		t.Fatal("another error did not stop the round")
	}
	if r.src.policies != 0 {
		t.Fatal("the round reached ApplyPolicies after another error")
	}
}
