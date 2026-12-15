package bundle

import "fmt"

// Limits of the desktop section's idle lock, in seconds (plan M22 decision 36 allows 1 to 60 minutes).
const (
	MinDesktopIdleLockSeconds = 60
	MaxDesktopIdleLockSeconds = 3600
)

// Desktop is the GNOME desktop policy of a device (schema v2 only, ADR 0062): a closed set of settings the agent
// writes as locked dconf keys. IdleLockSeconds 0 means the idle lock is not managed; every boolean is a restriction
// that applies when true. A device without an enabled policy has no section.
type Desktop struct {
	IdleLockSeconds             int  `json:"idle_lock_seconds,omitempty"`
	LockOnSuspend               bool `json:"lock_on_suspend,omitempty"`
	HideLockScreenNotifications bool `json:"hide_lock_screen_notifications,omitempty"`
	DisableAutomount            bool `json:"disable_automount,omitempty"`
	RemovableMediaReadOnly      bool `json:"removable_media_read_only,omitempty"`
	DisableLocation             bool `json:"disable_location,omitempty"`
	DisableTelemetry            bool `json:"disable_telemetry,omitempty"`
	HideUserList                bool `json:"hide_user_list,omitempty"`
}

// ValidateDesktop checks the ranges of a desktop section: idle_lock_seconds is 0 (not managed) or 60 to 3600 and a
// whole number of minutes. The message names the field.
func ValidateDesktop(d Desktop) error {
	if d.IdleLockSeconds == 0 {
		return nil
	}
	if d.IdleLockSeconds < MinDesktopIdleLockSeconds || d.IdleLockSeconds > MaxDesktopIdleLockSeconds {
		return fmt.Errorf("idle_lock_seconds must be %d to %d", MinDesktopIdleLockSeconds, MaxDesktopIdleLockSeconds)
	}
	if d.IdleLockSeconds%60 != 0 {
		return fmt.Errorf("idle_lock_seconds must be a whole number of minutes")
	}
	return nil
}

// DesktopResource turns the desktop section into the resource the agent plans and applies.
func DesktopResource(d Desktop) (Resource, error) { return resource(TypeDesktop, TypeDesktop, d) }
