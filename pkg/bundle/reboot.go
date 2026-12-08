package bundle

import "fmt"

// Modes of the reboot section (ADR 0058). A device whose resolved mode is off gets no section.
const (
	RebootModeOff     = "off"
	RebootModeNotify  = "notify"
	RebootModeEnforce = "enforce"
)

// Limits of the reboot section (ADR 0058 decision 1).
const (
	MaxRebootNotifyAfterDays = 30
	MinRebootDeadlineDays    = 1
	MaxRebootDeadlineDays    = 60
	MaxRebootMaxDeferrals    = 10
	MinRebootDeferralHours   = 1
	MaxRebootDeferralHours   = 72
)

// Reboot is the reboot policy of a device (schema v2 only, ADR 0058): what the agent does once a restart is pending.
// Mode is notify or enforce; DeadlineDays counts from the first sighting of the restart flag, and each deferral adds
// DeferralHours, at most MaxDeferrals times. Windows are the maintenance windows of the device, as in the software
// section; with none the restart may happen at any time after the deadline.
type Reboot struct {
	Mode            string           `json:"mode"`
	NotifyAfterDays int              `json:"notify_after_days"`
	DeadlineDays    int              `json:"deadline_days"`
	MaxDeferrals    int              `json:"max_deferrals"`
	DeferralHours   int              `json:"deferral_hours"`
	Windows         []SoftwareWindow `json:"windows,omitempty"`
}

// ValidateRebootMode reports whether mode is off, notify or enforce.
func ValidateRebootMode(mode string) error {
	switch mode {
	case RebootModeOff, RebootModeNotify, RebootModeEnforce:
		return nil
	}
	return fmt.Errorf("mode must be off, notify or enforce")
}

// ValidateReboot checks the ranges of a reboot section: a mode of off, notify or enforce, notify_after_days 0 to 30,
// deadline_days 1 to 60 and above notify_after_days, max_deferrals 0 to 10 and deferral_hours 1 to 72, and valid
// windows. The message names the field.
func ValidateReboot(r Reboot) error {
	if err := ValidateRebootMode(r.Mode); err != nil {
		return err
	}
	if r.NotifyAfterDays < 0 || r.NotifyAfterDays > MaxRebootNotifyAfterDays {
		return fmt.Errorf("notify_after_days must be 0 to %d", MaxRebootNotifyAfterDays)
	}
	if r.DeadlineDays < MinRebootDeadlineDays || r.DeadlineDays > MaxRebootDeadlineDays {
		return fmt.Errorf("deadline_days must be %d to %d", MinRebootDeadlineDays, MaxRebootDeadlineDays)
	}
	if r.DeadlineDays <= r.NotifyAfterDays {
		return fmt.Errorf("deadline_days must be greater than notify_after_days")
	}
	if r.MaxDeferrals < 0 || r.MaxDeferrals > MaxRebootMaxDeferrals {
		return fmt.Errorf("max_deferrals must be 0 to %d", MaxRebootMaxDeferrals)
	}
	if r.DeferralHours < MinRebootDeferralHours || r.DeferralHours > MaxRebootDeferralHours {
		return fmt.Errorf("deferral_hours must be %d to %d", MinRebootDeferralHours, MaxRebootDeferralHours)
	}
	if len(r.Windows) > MaxSoftwareWindows {
		return fmt.Errorf("windows must list at most %d windows", MaxSoftwareWindows)
	}
	for _, w := range r.Windows {
		if err := ValidateSoftwareWindow(w); err != nil {
			return fmt.Errorf("windows: %w", err)
		}
	}
	return nil
}
