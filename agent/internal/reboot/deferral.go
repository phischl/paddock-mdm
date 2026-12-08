package reboot

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/pkg/protocol"
)

// StateNone is the state of View while no restart is pending.
const StateNone = "none"

// DeferWithin is how long before its target a restart can be deferred without a warning having been shown.
const DeferWithin = 24 * time.Hour

// Refusals of Defer; the self-service socket maps them to 409 not_scheduled and no_deferrals_left.
var (
	ErrNotScheduled    = errors.New("no restart is scheduled")
	ErrNoDeferralsLeft = errors.New("no deferral is left")
)

// Deferred is the data of reboot.deferred. It names no user and no UID: who deferred is not recorded (plan M20
// decision 15, privacy).
type Deferred struct {
	DeferralsUsed int `json:"deferrals_used"`
	MaxDeferrals  int `json:"max_deferrals"`
}

// View is the body of GET /v1/reboot and of a successful POST /v1/reboot/defer (plan M20 §6.3).
type View struct {
	State         string     `json:"state"`
	PendingSince  time.Time  `json:"pending_since"`
	DueAt         *time.Time `json:"due_at,omitempty"`
	DeferralsUsed int        `json:"deferrals_used"`
	MaxDeferrals  int        `json:"max_deferrals"`
	DeferralHours int        `json:"deferral_hours"`
	CanDefer      bool       `json:"can_defer"`
}

// warnUser shows the warning to one UID, with the Later button while a deferral is left.
func (m *Manager) warnUser(ctx context.Context, uid int, t catalog, body string, p *bundle.Reboot) bool {
	if m.c.NotifyLater == nil || m.st.DeferralsUsed >= p.MaxDeferrals {
		return m.c.Notify(ctx, uid, t.warningSummary, body)
	}
	// A button answers for the target it was shown for: once a deferral moved it, an older notification's button
	// must not spend another deferral.
	target := m.st.Warned.Target
	if m.c.NotifyLater(ctx, uid, t.warningSummary, body, t.laterLabel, func() {
		if _, err := m.deferFor(ctx, &target); err != nil {
			slog.InfoContext(ctx, "the restart was not deferred from the notification", "error", err)
		}
	}) {
		return true
	}
	// notify-send without --action support (libnotify before 0.8) fails; the warning must still reach the user.
	return m.c.Notify(ctx, uid, t.warningSummary, body)
}

// deferrable returns the restart target a deferral would move, or why none can be deferred: only in mode enforce,
// while a restart is pending and not yet requested, once a warning for the current target was shown or the target
// is at most DeferWithin away, and while deferrals are left (plan M20 decision 15).
func (m *Manager) deferrable(now time.Time, p *bundle.Reboot) (time.Time, error) {
	if p == nil || p.Mode != bundle.RebootModeEnforce || m.unresolved || m.st.PendingSince.IsZero() ||
		m.st.RestartRequestedAt != nil || !m.c.Flag() || (m.c.ReportOnly != nil && m.c.ReportOnly()) {
		return time.Time{}, ErrNotScheduled
	}
	target := m.target(now, p)
	warned := m.st.Warned.Target.Equal(target) && len(m.st.Warned.Levels) > 0
	if !warned && now.Before(target.Add(-DeferWithin)) {
		return time.Time{}, ErrNotScheduled
	}
	if m.st.DeferralsUsed >= p.MaxDeferrals {
		return time.Time{}, ErrNoDeferralsLeft
	}
	return target, nil
}

// Defer moves the pending restart by the policy's deferral hours: deferred_until = max(target, now) + deferral_hours,
// which is never earlier than the current target, so a deferral cannot make the restart come sooner. The final warning of
// the old target is void; the manager shows the warnings of the new one. It returns the new View. Any caller counts,
// and who it was is not recorded.
func (m *Manager) Defer(ctx context.Context) (View, error) {
	return m.deferFor(ctx, nil)
}

// deferFor is Defer; with bound set it refuses once the restart target is no longer bound (a notification's button).
func (m *Manager) deferFor(ctx context.Context, bound *time.Time) (View, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.c.Policy()
	now := m.c.Now().UTC()
	target, err := m.deferrable(now, p)
	if err != nil {
		return View{}, err
	}
	if bound != nil && !target.Equal(*bound) {
		return View{}, ErrNotScheduled
	}
	from := target
	if now.After(from) {
		from = now
	}
	until := from.Add(time.Duration(p.DeferralHours) * time.Hour)
	before := m.st
	m.st.DeferralsUsed++
	m.st.DeferredUntil = until
	m.st.Warned = Warned{}
	m.clearFinalWarning()
	if err := save(m.c.Path, m.st); err != nil {
		m.st = before
		return View{}, fmt.Errorf("record the deferral: %w", err)
	}
	slog.InfoContext(ctx, "the restart was deferred", "deferrals_used", m.st.DeferralsUsed, "restart_not_before", m.st.DeferredUntil)
	m.emit(protocol.EventRebootDeferred, Deferred{DeferralsUsed: m.st.DeferralsUsed, MaxDeferrals: p.MaxDeferrals})
	due := Target(m.st.DeferredUntil, now, p.Windows)
	m.last = &protocol.RebootStatus{PendingSince: m.st.PendingSince, DueAt: &due, DeferralsUsed: m.st.DeferralsUsed, State: StateScheduled}
	return m.view(now, p), nil
}

// View reports the pending restart as of the latest evaluation, StateNone when there is none or the bundle has no
// reboot section.
func (m *Manager) View() View {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.view(m.c.Now().UTC(), m.c.Policy())
}

func (m *Manager) view(now time.Time, p *bundle.Reboot) View {
	if m.last == nil || p == nil || m.st.PendingSince.IsZero() {
		return View{State: StateNone}
	}
	_, err := m.deferrable(now, p)
	return View{State: m.last.State, PendingSince: m.last.PendingSince, DueAt: m.last.DueAt, DeferralsUsed: m.st.DeferralsUsed,
		MaxDeferrals: p.MaxDeferrals, DeferralHours: p.DeferralHours, CanDefer: err == nil}
}
