package inventory

import (
	"time"

	"github.com/google/uuid"
)

// HardwareUUIDSharedConfirm is how long a device must be affected before it is reported: a machine enrolled again with
// a current agent names its host within that time and leaves the condition without a report (plan M5a amendment
// 2026-12-08 g, G-3).
const HardwareUUIDSharedConfirm = ClaimQuiet

// SharedDevice is one row of paddock_inventory_shared_uuids: a device that has not named its inventory host while
// another holder reports its hardware UUID (Affected), or that still carries an episode.
type SharedDevice struct {
	DeviceID, OrganizationID uuid.UUID
	Affected                 bool
	Since, ReportedAt        *time.Time
}

// SharedWatch is one organization's part of a round: Start (affected, no episode), Clear (episode, no longer
// affected) and Report (affected, episode for at least HardwareUUIDSharedConfirm, not reported).
type SharedWatch struct {
	Start, Clear []uuid.UUID
	Report       []SharedDevice
}

// DecideShared decides the round per organization. A device that starts its episode is never due in the same round.
func DecideShared(devices []SharedDevice, now time.Time) map[uuid.UUID]SharedWatch {
	out := map[uuid.UUID]SharedWatch{}
	for _, d := range devices {
		w := out[d.OrganizationID]
		switch {
		case d.Affected && d.Since == nil:
			w.Start = append(w.Start, d.DeviceID)
		case !d.Affected && d.Since != nil:
			w.Clear = append(w.Clear, d.DeviceID)
		case d.Affected && d.ReportedAt == nil && now.Sub(*d.Since) >= HardwareUUIDSharedConfirm:
			w.Report = append(w.Report, d)
		default:
			continue
		}
		out[d.OrganizationID] = w
	}
	return out
}
