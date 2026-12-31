// Package desktop holds the rules of the GNOME desktop policy (ADR 0062): the settings of an organization or a device
// group, their validation and how the rows that apply to a device resolve into one section, strictest wins. The
// ranges are decided by pkg/bundle, shared with the agent.
package desktop

import (
	"fmt"

	"github.com/phischl/paddock-mdm/pkg/bundle"
)

// DefaultIdleLockMinutes is the idle lock of an organization that switches the policy on without choosing one
// (ADR 0062, maintainer decision 2026-12-08).
const DefaultIdleLockMinutes = 10

// Settings are the desktop policy of an organization or, as an override, of a device group. A row that is not
// Enabled counts for nothing. IdleLockMinutes nil leaves the idle lock to the other rows.
type Settings struct {
	Enabled                     bool
	IdleLockMinutes             *int
	LockOnSuspend               bool
	HideLockScreenNotifications bool
	DisableAutomount            bool
	RemovableMediaReadOnly      bool
	DisableLocation             bool
	DisableTelemetry            bool
	HideUserList                bool
}

// Defaults returns the settings of an organization without a row: the policy is off.
func Defaults() Settings {
	return Settings{LockOnSuspend: true}
}

// Validate checks the ranges of s; the message names the field.
func (s Settings) Validate() error {
	lo, hi := bundle.MinDesktopIdleLockSeconds/60, bundle.MaxDesktopIdleLockSeconds/60
	if m := s.IdleLockMinutes; m != nil && (*m < lo || *m > hi) {
		return fmt.Errorf("idle_lock_minutes must be %d to %d", lo, hi)
	}
	return nil
}

// Resolve returns the section of a device: nil when no applicable row is enabled. Otherwise the idle lock is the
// smallest value of the enabled rows that set one, and every boolean is true when any enabled row sets it. The
// organization's row and the rows of the device's groups all count (ADR 0062 decision D2).
func Resolve(org Settings, groups []Settings) *bundle.Desktop {
	var out bundle.Desktop
	var enabled bool
	idle := 0
	for _, s := range append([]Settings{org}, groups...) {
		if !s.Enabled {
			continue
		}
		enabled = true
		if s.IdleLockMinutes != nil && (idle == 0 || *s.IdleLockMinutes < idle) {
			idle = *s.IdleLockMinutes
		}
		out.LockOnSuspend = out.LockOnSuspend || s.LockOnSuspend
		out.HideLockScreenNotifications = out.HideLockScreenNotifications || s.HideLockScreenNotifications
		out.DisableAutomount = out.DisableAutomount || s.DisableAutomount
		out.RemovableMediaReadOnly = out.RemovableMediaReadOnly || s.RemovableMediaReadOnly
		out.DisableLocation = out.DisableLocation || s.DisableLocation
		out.DisableTelemetry = out.DisableTelemetry || s.DisableTelemetry
		out.HideUserList = out.HideUserList || s.HideUserList
	}
	if !enabled {
		return nil
	}
	out.IdleLockSeconds = idle * 60
	return &out
}
