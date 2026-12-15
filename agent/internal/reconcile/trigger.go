package reconcile

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/phischl/paddock-mdm/pkg/policy"
)

// TriggerTimeout bounds one trigger command (plan M22 decision 11).
const TriggerTimeout = 120 * time.Second

// TriggerStep is one command of a trigger pass. Covers are the pending triggers whose outcome is that of Trigger:
// Trigger itself and, for a restart_unit, the reload_unit of the same unit, which the restart makes redundant (plan
// M22 decision 10).
type TriggerStep struct {
	Trigger string
	Covers  []string
}

// triggerRank is the position of a trigger's kind in a pass (plan M22 decision 10).
func triggerRank(t string) int {
	switch {
	case t == policy.TriggerSystemdDaemonReload:
		return 0
	case t == policy.TriggerUpdateCACertificates:
		return 1
	case t == policy.TriggerDconfUpdate:
		return 2
	case strings.HasPrefix(t, policy.TriggerReloadUnit):
		return 3
	default:
		return 4
	}
}

// OrderTriggers returns the steps of a trigger pass over pending: each valid trigger once, in the order
// systemd_daemon_reload, update_ca_certificates, dconf_update, reload_unit sorted by unit, restart_unit sorted by
// unit; a unit with both gets the restart only. A trigger that policy.ValidateTrigger refuses gets no step.
func OrderTriggers(pending []string) []TriggerStep {
	var valid []string
	for _, t := range pending {
		if policy.ValidateTrigger(t) == nil && !slices.Contains(valid, t) {
			valid = append(valid, t)
		}
	}
	slices.SortFunc(valid, func(a, b string) int {
		if ra, rb := triggerRank(a), triggerRank(b); ra != rb {
			return ra - rb
		}
		return strings.Compare(a, b)
	})
	var steps []TriggerStep
	for _, t := range valid {
		if unit, ok := strings.CutPrefix(t, policy.TriggerReloadUnit); ok && slices.Contains(valid, policy.TriggerRestartUnit+unit) {
			continue
		}
		covers := []string{t}
		if unit, ok := strings.CutPrefix(t, policy.TriggerRestartUnit); ok && slices.Contains(valid, policy.TriggerReloadUnit+unit) {
			covers = append(covers, policy.TriggerReloadUnit+unit)
		}
		steps = append(steps, TriggerStep{Trigger: t, Covers: covers})
	}
	return steps
}

// RunTrigger runs the fixed command of trigger t within TriggerTimeout (plan M22 decision 11): no shell, and no
// argument but the unit name of a reload_unit or restart_unit that passed policy.ValidateTrigger. A non-zero exit
// is an error.
func RunTrigger(ctx context.Context, sys System, t string) error {
	if err := policy.ValidateTrigger(t); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, TriggerTimeout)
	defer cancel()
	var (
		out  string
		exit int
		err  error
	)
	switch {
	case t == policy.TriggerSystemdDaemonReload:
		out, exit, err = sys.Systemctl(ctx, "daemon-reload")
	case t == policy.TriggerUpdateCACertificates:
		out, exit, err = sys.UpdateCACertificates(ctx)
	case t == policy.TriggerDconfUpdate:
		out, exit, err = sys.Dconf(ctx, "update")
	case strings.HasPrefix(t, policy.TriggerReloadUnit):
		out, exit, err = sys.Systemctl(ctx, "reload", strings.TrimPrefix(t, policy.TriggerReloadUnit))
	default:
		out, exit, err = sys.Systemctl(ctx, "try-restart", strings.TrimPrefix(t, policy.TriggerRestartUnit))
	}
	if err != nil {
		return fmt.Errorf("trigger %s: %w", t, err)
	}
	if exit != 0 {
		return fmt.Errorf("trigger %s: exit %d: %s", t, exit, strings.TrimSpace(out))
	}
	return nil
}

// UnitAbsent reports whether systemd answers LoadState=not-found for unit (plan M22 decision 82), with the query of
// the watch section under TriggerTimeout. A failed query or an incomplete answer is an error; every other state is
// false.
func UnitAbsent(ctx context.Context, sys System, unit string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, TriggerTimeout)
	defer cancel()
	state, err := watchState(ctx, sys, unit)
	if err != nil {
		return false, err
	}
	return state == WatchMissing, nil
}
