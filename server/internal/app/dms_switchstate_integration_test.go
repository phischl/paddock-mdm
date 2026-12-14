package app_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/server/internal/app"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
	"github.com/phischl/paddock-mdm/server/internal/principal"
)

// TestDMSSwitchState: a system principal of an organization reads that organization's own settings and never
// another's; without an organization in the context the read fails closed (plan M4c.2 decision 11).
func TestDMSSwitchState(t *testing.T) {
	h := newHarness(t)
	dms := app.NewDMS(h.runner, h.orgPool, nopCommands{}, false, false)
	other := uuid.Must(uuid.NewV7())
	for _, o := range []struct {
		id     uuid.UUID
		slug   string
		period int
		warn   string
	}{{h.org, "", 9, "{3,1}"}, {other, "o" + other.String()[24:], 30, "{3}"}} {
		if o.id != h.org {
			if _, err := h.super.Exec(context.Background(), "INSERT INTO organization (id, slug, name, status) VALUES ($1, $2, 'Other', 'active')", o.id, o.slug); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := h.super.Exec(context.Background(),
			"INSERT INTO organization_dms_settings (organization_id, enabled, period_days, warn_days) VALUES ($1, true, $2, $3)", o.id, o.period, o.warn); err != nil {
			t.Fatal(err)
		}
	}
	sys := func(org uuid.UUID) context.Context {
		return principal.With(context.Background(), principal.Principal{Kind: principal.KindSystem, Display: "worker", OrganizationID: org})
	}

	got, err := dms.SwitchState(sys(h.org))
	if err != nil || !got.Enabled || got.PeriodDays != 9 || !slices.Equal(got.WarnDays, []int{3, 1}) {
		t.Fatalf("own settings: %+v %v", got, err)
	}
	if got, err = dms.SwitchState(sys(other)); err != nil || got.PeriodDays != 30 || !slices.Equal(got.WarnDays, []int{3}) {
		t.Fatalf("other organization: %+v %v", got, err)
	}
	if _, err := dms.SwitchState(principal.With(context.Background(), principal.Principal{Kind: principal.KindSystem})); !errors.Is(err, db.ErrNoOrganization) {
		t.Fatalf("without organization: %v", err)
	}
	if _, err := dms.SwitchState(context.Background()); !errors.Is(err, db.ErrNoOrganization) {
		t.Fatalf("without principal: %v", err)
	}
}
