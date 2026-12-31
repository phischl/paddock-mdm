package app_test

import (
	"context"
	"errors"
	"testing"

	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/domain/declarative"
	"github.com/phischl/paddock-mdm/server/internal/principal"
	"github.com/phischl/paddock-mdm/server/internal/problem"
)

// TestManagedUnitRefusesSessionCritical (plan M22 decision 72, PDK-1377): create, update and a declarative apply refuse
// a managed unit that is session- or system-critical, also under its D-Bus or generic alias, with unit_not_allowed, and
// store nothing; an ordinary service is still accepted.
func TestManagedUnitRefusesSessionCritical(t *testing.T) {
	h := newWriteHarness(t)
	admin := h.account(t, principal.RoleOrgAdmin, true)
	ctx := principal.With(context.Background(), admin)
	critical := []string{"display-manager.service", "dbus-org.freedesktop.login1.service", "dbus.service", "user@1000.service", "Rescue.service"}
	for _, name := range critical {
		if _, err := h.files.CreateUnit(ctx, app.UnitInput{Unit: strPtr(name)}); !errors.Is(err, problem.UnitNotAllowed) {
			t.Errorf("create %s = %v, want unit_not_allowed", name, err)
		}
	}
	unit, err := h.files.CreateUnit(ctx, app.UnitInput{Unit: strPtr("nginx.service")})
	if err != nil {
		t.Fatalf("create nginx.service = %v", err)
	}
	for _, name := range critical {
		if _, err := h.files.UpdateUnit(ctx, unit.ID, app.UnitInput{Unit: strPtr(name)}); !errors.Is(err, problem.UnitNotAllowed) {
			t.Errorf("update to %s = %v, want unit_not_allowed", name, err)
		}
	}
	doc := h.export(t, admin)
	*doc.ManagedUnits = append(*doc.ManagedUnits, declarative.ManagedUnit{Unit: "display-manager.service", Enabled: false, Active: false})
	if _, _, err := h.config.Apply(ctx, raw(t, doc), ""); !errors.Is(err, problem.UnitNotAllowed) {
		t.Errorf("declarative apply = %v, want unit_not_allowed", err)
	}
	if n := h.count(t, "SELECT count(*) FROM managed_unit WHERE organization_id = $1", h.org); n != 1 {
		t.Fatalf("%d managed units, want only nginx.service", n)
	}
	if n := h.count(t, "SELECT count(*) FROM managed_unit WHERE organization_id = $1 AND unit = 'nginx.service'", h.org); n != 1 {
		t.Fatal("nginx.service changed by a refused update")
	}
}
