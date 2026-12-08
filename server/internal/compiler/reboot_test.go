package compiler_test

import (
	"testing"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/server/internal/domain/statechange"
)

// TestRebootSection (PDK-1165, ADR 0058): the reboot section is rendered only for an agent from 0.1.0-alpha.12 on
// (a development build counts as current) and only while the resolved mode is not off; a device in two groups with
// overrides takes the least intrusive mode and the largest numbers; windows are those of software.windows.
func TestRebootSection(t *testing.T) {
	w := newWorld(t)
	both := w.v2Device("{1,2}", w.g1, w.g2)
	first := w.v2Device("{1,2}", w.g1)
	none := w.v2Device("{1,2}")
	dev := w.v2Device("{1,2}", w.g1)
	old := w.v2Device("{1,2}", w.g1)
	w.agentAt(both, "0.1.0-alpha.12")
	w.agentAt(first, "0.1.0-alpha.13")
	w.agentAt(none, "0.1.0-alpha.12")
	w.agentAt(dev, "0.0.0-dev")
	w.agentAt(old, "0.1.0-alpha.11")
	compile := func() { w.mustCompile(statechange.ScopeOrg, w.org) }
	reboot := func(d uuid.UUID) *bundle.Reboot { return w.fetch(d).Reboot }

	compile()
	for _, d := range []uuid.UUID{both, first, none, dev, old} {
		if r := reboot(d); r != nil {
			t.Fatalf("reboot section without settings: %+v", r)
		}
	}

	// Organization mode notify: current agents get the section, an agent before alpha.12 does not.
	w.exec(`INSERT INTO organization_reboot_settings (organization_id, mode, notify_after_days, deadline_days, max_deferrals,
		deferral_hours) VALUES ($1, 'notify', 2, 10, 4, 12)`, w.org)
	compile()
	want := bundle.Reboot{Mode: "notify", NotifyAfterDays: 2, DeadlineDays: 10, MaxDeferrals: 4, DeferralHours: 12}
	for _, d := range []uuid.UUID{both, first, none, dev} {
		if r := reboot(d); r == nil || r.Mode != want.Mode || r.NotifyAfterDays != 2 || r.DeadlineDays != 10 || r.MaxDeferrals != 4 ||
			r.DeferralHours != 12 || r.Windows != nil {
			t.Fatalf("organization policy: %+v, want %+v", r, want)
		}
	}
	if r := reboot(old); r != nil {
		t.Fatalf("an agent before alpha.12 got %+v", r)
	}

	// Two overrides: the least intrusive mode, the maximum of each number; the windows are those of software.windows.
	w.exec(`INSERT INTO device_group_reboot_policy (organization_id, device_group_id, mode, notify_after_days, deadline_days,
		max_deferrals, deferral_hours) VALUES ($1, $2, 'notify', 1, 14, 2, 48), ($1, $3, 'enforce', 0, 3, 5, 24)`, w.org, w.g1, w.g2)
	w.exec(`INSERT INTO device_group_maintenance_window (organization_id, device_group_id, days, start_minute, duration_minutes, timezone)
		VALUES ($1, $2, '{6,7}', 0, 1440, 'UTC')`, w.org, w.g2)
	compile()
	r := reboot(both)
	if r == nil || r.Mode != "notify" || r.NotifyAfterDays != 1 || r.DeadlineDays != 14 || r.MaxDeferrals != 5 || r.DeferralHours != 48 {
		t.Fatalf("two overrides: %+v", r)
	}
	if len(r.Windows) != 1 || r.Windows[0].Timezone != "UTC" || r.Windows[0].DurationMinutes != 1440 {
		t.Fatalf("windows %+v", r.Windows)
	}
	if sw := w.fetch(both).Software; sw != nil && len(sw.Windows) != len(r.Windows) {
		t.Fatalf("software windows %+v differ from reboot windows %+v", sw.Windows, r.Windows)
	}
	if err := bundle.ValidateReboot(*r); err != nil {
		t.Fatalf("compiled section fails ValidateReboot: %v", err)
	}
	// A device with one override takes it alone, not the organization's numbers.
	if r := reboot(first); r == nil || r.Mode != "notify" || r.DeadlineDays != 14 || r.MaxDeferrals != 2 || r.Windows != nil {
		t.Fatalf("one override: %+v", r)
	}
	// A device in no group follows the organization.
	if r := reboot(none); r == nil || r.DeadlineDays != 10 {
		t.Fatalf("no group: %+v", r)
	}

	// Mode off, by an override or by the organization, leaves no section.
	w.exec("UPDATE device_group_reboot_policy SET mode = 'off' WHERE device_group_id = $1", w.g1)
	compile()
	if r := reboot(both); r != nil {
		t.Fatalf("an override of off still rendered %+v", r)
	}
	w.exec("DELETE FROM device_group_reboot_policy")
	w.exec("UPDATE organization_reboot_settings SET mode = 'off'")
	compile()
	for _, d := range []uuid.UUID{both, first, none, dev} {
		if r := reboot(d); r != nil {
			t.Fatalf("organization mode off still rendered %+v", r)
		}
	}
}
