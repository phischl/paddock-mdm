// Package reboot holds the rules of the reboot policy (ADR 0058): the settings of an organization or a device group,
// their defaults, their validation and how the overrides of a device's groups resolve into one policy. The ranges are
// decided by pkg/bundle, shared with the agent.
package reboot

import (
	"github.com/phischl/paddock-mdm/pkg/bundle"
)

// Modes of a reboot policy, from the least to the most intrusive.
const (
	ModeOff     = bundle.RebootModeOff
	ModeNotify  = bundle.RebootModeNotify
	ModeEnforce = bundle.RebootModeEnforce
)

// Defaults of an organization that never changed its reboot settings: nothing happens (ADR 0058 decision 1).
const (
	DefaultNotifyAfterDays = 1
	DefaultDeadlineDays    = 7
	DefaultMaxDeferrals    = 3
	DefaultDeferralHours   = 24
)

// Settings are the reboot policy of an organization or, as an override, of a device group.
type Settings struct {
	Mode            string
	NotifyAfterDays int
	DeadlineDays    int
	MaxDeferrals    int
	DeferralHours   int
}

// Defaults returns the settings of an organization without a row.
func Defaults() Settings {
	return Settings{Mode: ModeOff, NotifyAfterDays: DefaultNotifyAfterDays, DeadlineDays: DefaultDeadlineDays,
		MaxDeferrals: DefaultMaxDeferrals, DeferralHours: DefaultDeferralHours}
}

// Validate checks the ranges of s; deadline_days must be greater than notify_after_days.
func (s Settings) Validate() error {
	return bundle.ValidateReboot(s.Section(nil))
}

// Section returns s as the bundle section with windows.
func (s Settings) Section(windows []bundle.SoftwareWindow) bundle.Reboot {
	return bundle.Reboot{Mode: s.Mode, NotifyAfterDays: s.NotifyAfterDays, DeadlineDays: s.DeadlineDays,
		MaxDeferrals: s.MaxDeferrals, DeferralHours: s.DeferralHours, Windows: windows}
}

// rank orders the modes by intrusiveness; an unknown mode ranks as off so that it never restarts anything.
func rank(mode string) int {
	switch mode {
	case ModeEnforce:
		return 2
	case ModeNotify:
		return 1
	}
	return 0
}

// Resolve returns the policy of a device: the organization's settings without overrides; otherwise the least
// intrusive mode of the overrides and the largest value of each number. A false restart costs more than a late one
// (ADR 0058 decision 1), so the least intrusive mode wins.
func Resolve(org Settings, groups []Settings) Settings {
	if len(groups) == 0 {
		return org
	}
	out := groups[0]
	for _, g := range groups[1:] {
		if rank(g.Mode) < rank(out.Mode) {
			out.Mode = g.Mode
		}
		out.NotifyAfterDays = max(out.NotifyAfterDays, g.NotifyAfterDays)
		out.DeadlineDays = max(out.DeadlineDays, g.DeadlineDays)
		out.MaxDeferrals = max(out.MaxDeferrals, g.MaxDeferrals)
		out.DeferralHours = max(out.DeferralHours, g.DeferralHours)
	}
	return out
}
