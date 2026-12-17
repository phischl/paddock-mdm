package app_test

import (
	"context"
	"slices"
	"testing"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/server/internal/ports"
	"github.com/phischl/paddock-mdm/server/internal/principal"
)

// TestRetireSkipsRefThatNamesNoHost (PDK-1386b, regression): both retirement paths succeed for a device whose stored
// reference cannot be a host ID and reserve nothing for it; a digit-only reference, even a non-canonical one with
// leading zeros, is still reserved unchanged.
func TestRetireSkipsRefThatNamesNoHost(t *testing.T) {
	w := newUninstallWorld(t)
	reserved := func(dev uuid.UUID) string {
		t.Helper()
		var got *string
		if err := w.super.QueryRow(context.Background(), `SELECT string_agg(host_id || ' ' || reason, ',')
			FROM device_inventory_left_host WHERE device_id = $1`, dev).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got == nil {
			return ""
		}
		return *got
	}
	state := func(dev uuid.UUID) (s string) {
		t.Helper()
		if err := w.super.QueryRow(context.Background(), "SELECT state FROM device WHERE id = $1", dev).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	byAdmin := w.device
	byReport, _ := w.newDevice(t, w.org, "active")
	padded, _ := w.newDevice(t, w.org, "active")
	paddedRef := "00" + hostID()
	w.exec(t, "INSERT INTO device_inventory_ref (device_id, organization_id, external_id) VALUES ($1, $4, $5), ($2, $4, $6), ($3, $4, $7)",
		byAdmin, byReport, padded, w.org, "pc-"+byAdmin.String(), "pc-"+byReport.String(), paddedRef)
	admin := w.as(w.org, principal.RoleOrgAdmin, true)
	if _, err := w.devices.Retire(admin, byAdmin); err != nil {
		t.Fatalf("admin retirement: %v", err)
	}
	w.exec(t, "UPDATE device SET uninstalled_at = now() WHERE id = $1", byReport)
	if retired, err := w.reports.RetireUninstalled(systemCtx(w.org), byReport); err != nil || !retired {
		t.Fatalf("retire uninstalled: %v %v", retired, err)
	}
	if _, err := w.devices.Retire(admin, padded); err != nil {
		t.Fatalf("padded retirement: %v", err)
	}
	if state(byAdmin) != "retired" || state(byReport) != "retired" || state(padded) != "retired" {
		t.Fatalf("states %s %s %s", state(byAdmin), state(byReport), state(padded))
	}
	if reserved(byAdmin) != "" || reserved(byReport) != "" || reserved(padded) != paddedRef+" retired" {
		t.Fatalf("admin %q, report %q, padded %q", reserved(byAdmin), reserved(byReport), reserved(padded))
	}
	params, outcome := w.event(t, "device.retired")
	if outcome != "success" {
		t.Fatalf("device.retired %s %v", outcome, params)
	}
}

// TestStoreHostSkipsReplacedRefThatNamesNoHost (PDK-1386b, regression): the inventory sync replaces a stored
// reference that cannot be a host ID without reserving it, so the host is stored instead of refused; a replaced
// digit-only reference with leading zeros is reserved unchanged.
func TestStoreHostSkipsReplacedRefThatNamesNoHost(t *testing.T) {
	h := newInventoryHarness(t)
	org, dev := h.device(t, uuid.Nil, uuid.NewString(), "active")
	if _, err := h.super.Exec(context.Background(), "INSERT INTO device_inventory_ref (device_id, organization_id, external_id) VALUES ($1, $2, $3)",
		dev, org, "pc-"+dev.String()); err != nil {
		t.Fatal(err)
	}
	padded, next := ports.HostRef("00"+hostID()), ports.HostRef(hostID())
	store := func(ref ports.HostRef) {
		t.Helper()
		if err := h.sync.StoreHost(systemCtx(org), dev, ref, ports.HostInventory{}); err != nil {
			t.Fatalf("store %s: %v", ref, err)
		}
	}
	store(padded)
	if got := h.left(t, dev); len(got) != 0 {
		t.Fatalf("replacing a reference that names no host reserved %v", got)
	}
	var stored string
	if err := h.super.QueryRow(context.Background(), "SELECT external_id FROM device_inventory_ref WHERE device_id = $1", dev).
		Scan(&stored); err != nil || stored != string(padded) {
		t.Fatalf("stored %q %v", stored, err)
	}
	store(next)
	if got := h.left(t, dev); !slices.Equal(got, []string{string(padded) + " replaced true"}) {
		t.Fatalf("replaced padded: %v", got)
	}
}
