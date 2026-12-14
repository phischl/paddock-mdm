package inventory

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

// TestDecideShared (plan M5a amendment 2026-12-08 g, G-3): an affected device starts an episode and is reported once
// it lasted HardwareUUIDSharedConfirm, an ended episode is cleared without a report, a reported device is not reported
// again and a new episode is reported again.
func TestDecideShared(t *testing.T) {
	org, dev := uuid.New(), uuid.New()
	now := time.Now().UTC()
	at := func(d time.Duration) *time.Time { t := now.Add(-d); return &t }
	one := func(d SharedDevice) SharedWatch { return DecideShared([]SharedDevice{d}, now)[org] }

	cases := []struct {
		name  string
		d     SharedDevice
		start bool
		clear bool
		rep   bool
	}{
		{"affected without episode starts", SharedDevice{DeviceID: dev, OrganizationID: org, Affected: true}, true, false, false},
		{"not due before the window", SharedDevice{DeviceID: dev, OrganizationID: org, Affected: true, Since: at(HardwareUUIDSharedConfirm - time.Second)}, false, false, false},
		{"due at the window", SharedDevice{DeviceID: dev, OrganizationID: org, Affected: true, Since: at(HardwareUUIDSharedConfirm)}, false, false, true},
		{"reported once per episode", SharedDevice{DeviceID: dev, OrganizationID: org, Affected: true, Since: at(3 * time.Hour), ReportedAt: at(time.Hour)}, false, false, false},
		{"ended episode clears", SharedDevice{DeviceID: dev, OrganizationID: org, Since: at(time.Minute)}, false, true, false},
		{"ended reported episode clears", SharedDevice{DeviceID: dev, OrganizationID: org, Since: at(3 * time.Hour), ReportedAt: at(time.Hour)}, false, true, false},
		{"unaffected without episode is ignored", SharedDevice{DeviceID: dev, OrganizationID: org}, false, false, false},
	}
	for _, c := range cases {
		w := one(c.d)
		if (len(w.Start) == 1) != c.start || (len(w.Clear) == 1) != c.clear || (len(w.Report) == 1) != c.rep {
			t.Errorf("%s: %+v", c.name, w)
		}
	}
	if got := DecideShared(nil, now); len(got) != 0 {
		t.Fatalf("%v", got)
	}
	other := uuid.New()
	got := DecideShared([]SharedDevice{{DeviceID: dev, OrganizationID: org, Affected: true}, {DeviceID: uuid.New(), OrganizationID: other, Since: at(time.Minute)}}, now)
	if len(got[org].Start) != 1 || len(got[other].Clear) != 1 || len(got[org].Clear) != 0 {
		t.Fatalf("organizations are not separated: %+v", got)
	}
}
