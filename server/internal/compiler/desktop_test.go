package compiler_test

import (
	"testing"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/server/internal/domain/statechange"
)

// TestDesktopSection (PDK-1189, ADR 0062): the desktop section is rendered only for an agent from 0.1.0-alpha.13 on (a
// development build counts as current) and only while an applicable row is enabled; the organization's row and the
// rows of the device's groups resolve strictest-wins, and a row that is not enabled counts for nothing.
func TestDesktopSection(t *testing.T) {
	w := newWorld(t)
	both := w.v2Device("{1,2}", w.g1, w.g2)
	first := w.v2Device("{1,2}", w.g1)
	none := w.v2Device("{1,2}")
	dev := w.v2Device("{1,2}", w.g1)
	old := w.v2Device("{1,2}", w.g1)
	w.agentAt(both, "0.1.0-alpha.13")
	w.agentAt(first, "0.1.0-alpha.13")
	w.agentAt(none, "0.1.0-alpha.13")
	w.agentAt(dev, "0.0.0-dev")
	w.agentAt(old, "0.1.0-alpha.12")
	compile := func() { w.mustCompile(statechange.ScopeOrg, w.org) }
	desktop := func(d uuid.UUID) *bundle.Desktop { return w.fetch(d).Desktop }

	compile()
	for _, d := range []uuid.UUID{both, first, none, dev, old} {
		if s := desktop(d); s != nil {
			t.Fatalf("desktop section without a policy: %+v", s)
		}
	}

	// A row that is not enabled renders nothing.
	w.exec(`INSERT INTO organization_desktop_policy (organization_id, enabled, idle_lock_minutes) VALUES ($1, false, 5)`, w.org)
	compile()
	if s := desktop(none); s != nil {
		t.Fatalf("a disabled organization row rendered %+v", s)
	}

	// Organization 15 minutes: current agents get the section, an agent before alpha.13 does not.
	w.exec(`UPDATE organization_desktop_policy SET enabled = true, idle_lock_minutes = 15, lock_on_suspend = true`)
	compile()
	for _, d := range []uuid.UUID{both, first, none, dev} {
		if s := desktop(d); s == nil || *s != (bundle.Desktop{IdleLockSeconds: 900, LockOnSuspend: true}) {
			t.Fatalf("organization policy: %+v", s)
		}
	}
	if s := desktop(old); s != nil {
		t.Fatalf("an agent before alpha.13 got %+v", s)
	}

	// Group one 5 minutes, group two only a restriction: the idle lock is the smallest, the restriction applies to the
	// devices of group two alone.
	w.exec(`INSERT INTO device_group_desktop_policy (organization_id, device_group_id, enabled, idle_lock_minutes)
		VALUES ($1, $2, true, 5)`, w.org, w.g1)
	w.exec(`INSERT INTO device_group_desktop_policy (organization_id, device_group_id, enabled, disable_automount, hide_user_list)
		VALUES ($1, $2, true, true, true)`, w.org, w.g2)
	compile()
	s := desktop(both)
	if s == nil || *s != (bundle.Desktop{IdleLockSeconds: 300, LockOnSuspend: true, DisableAutomount: true, HideUserList: true}) {
		t.Fatalf("two groups: %+v", s)
	}
	if err := bundle.ValidateDesktop(*s); err != nil {
		t.Fatalf("compiled section fails ValidateDesktop: %v", err)
	}
	if s := desktop(first); s == nil || s.IdleLockSeconds != 300 || s.DisableAutomount {
		t.Fatalf("group one alone: %+v", s)
	}
	if s := desktop(none); s == nil || s.IdleLockSeconds != 900 || s.DisableAutomount {
		t.Fatalf("no group follows the organization: %+v", s)
	}

	// A row that is not enabled counts for nothing.
	w.exec("UPDATE device_group_desktop_policy SET enabled = false WHERE device_group_id = $1", w.g2)
	compile()
	if s := desktop(both); s == nil || s.DisableAutomount || s.IdleLockSeconds != 300 {
		t.Fatalf("a disabled group row still rendered %+v", s)
	}

	// A group row enables the section while the organization's row is off.
	w.exec("UPDATE organization_desktop_policy SET enabled = false")
	compile()
	if s := desktop(first); s == nil || s.IdleLockSeconds != 300 {
		t.Fatalf("group row with the organization off: %+v", s)
	}
	if s := desktop(none); s != nil {
		t.Fatalf("a device outside the group got %+v", s)
	}

	w.exec("DELETE FROM device_group_desktop_policy")
	compile()
	for _, d := range []uuid.UUID{both, first, none, dev} {
		if s := desktop(d); s != nil {
			t.Fatalf("no enabled row still rendered %+v", s)
		}
	}
}
