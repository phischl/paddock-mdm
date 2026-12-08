package worker

import (
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/phischl/paddock-mdm/server/internal/inventory"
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
