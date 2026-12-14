package reboot

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/phischl/paddock-mdm/agent/internal/fsutil"
)

// StateFile is the persisted state of the reboot manager (plan M20 decision 5).
const StateFile = "/var/lib/paddock/state/reboot.json"

// State is reboot.json. Every time is UTC. Warned and FinalWarnedAt belong to the restart target Warned.Target and
// are reset when the target changes (decision 8).
type State struct {
	// PendingSince is the first sighting of the restart flag; zero while no restart is pending.
	PendingSince time.Time `json:"pending_since"`
	// DeferralsUsed counts the deferrals of this pending restart; DeferredUntil is the latest restart moment they
	// (or a give-up of decision 10) set, zero before the first.
	DeferralsUsed int       `json:"deferrals_used"`
	DeferredUntil time.Time `json:"deferred_until"`
	Warned        Warned    `json:"warned"`
	// FinalWarnedAt is when the 15-minute warning for Warned.Target was last shown, FinalWarnedUIDs the UIDs it
	// reached and FinalWarnedBoot/FinalWarnedUptime the boot and CLOCK_BOOTTIME reading at that moment.
	FinalWarnedAt     *time.Time    `json:"final_warned_at,omitempty"`
	FinalWarnedUIDs   []int         `json:"final_warned_uids,omitempty"`
	FinalWarnedBoot   string        `json:"final_warned_boot_id,omitempty"`
	FinalWarnedUptime time.Duration `json:"final_warned_uptime_ns,omitempty"`
	// InhibitedSince is the first restart attempt an inhibitor or a failed systemctl call prevented, InhibitReason
	// the latest cause (inhibited or command_failed) and RetryAt the earliest next attempt (decision 10).
	InhibitedSince *time.Time `json:"inhibited_since,omitempty"`
	InhibitReason  string     `json:"inhibit_reason,omitempty"`
	RetryAt        *time.Time `json:"retry_at,omitempty"`
	// RestartBootID and RestartRequestedAt are written, synced, right before `systemctl reboot` (decision 11).
	RestartBootID      string     `json:"restart_boot_id,omitempty"`
	RestartRequestedAt *time.Time `json:"restart_requested_at,omitempty"`
	// LastNotified is the last restart notice per UID of a graphical session (decision 7); the UID, never a name.
	LastNotified map[string]time.Time `json:"last_notified,omitempty"`
}

// Warned are the warning levels already shown for one restart target.
type Warned struct {
	Target time.Time       `json:"target"`
	Levels []time.Duration `json:"levels,omitempty"`
}

// load reads the state; a missing file is the empty state, a corrupt one too (logged by the caller): the manager then
// sees the flag anew and starts counting from now, which only delays a restart.
func load(path string) (State, error) {
	var st State
	data, err := os.ReadFile(path) //nolint:gosec // the agent's own state file below its layout
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return st, fmt.Errorf("read %s: %w", path, err)
	}
	if err := json.Unmarshal(data, &st); err != nil {
		return State{}, fmt.Errorf("parse %s: %w", path, err)
	}
	return st, nil
}

// save writes the state atomically and synced (fsutil.WriteFile).
func save(path string, st State) error {
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if err := fsutil.WriteFile(path, data, 0o600, 0o700); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

// remove deletes the state file.
func remove(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove %s: %w", path, err)
	}
	return nil
}
