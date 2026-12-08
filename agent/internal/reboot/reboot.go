// Package reboot is the agent's reboot manager (ADR 0058, plan M20 decisions 5–13): it records since when the
// operating system asks for a restart (/var/run/reboot-required), tells the users of the device under a reboot policy
// and, only in mode enforce, restarts the device after its deadline, inside its maintenance window and 15 to 60
// minutes after a shown final warning. Without a reboot section in the applied bundle it only tracks the pending
// time (default off). It never restarts past a logind block inhibitor and never forces a restart; an unreachable
// server neither triggers nor prevents a restart (design contract 8). The deferral channel (self-service socket,
// notification action) is PDK-1167.
package reboot

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"slices"
	"strconv"
	"time"

	"github.com/phischl/paddock-mdm/agent/internal/reconcile"
	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/pkg/protocol"
)

// States of protocol.RebootStatus.
const (
	StatePending   = "pending"
	StateNotified  = "notified"
	StateScheduled = "scheduled"
	StateBlocked   = "blocked"
	StateInhibited = "inhibited"
)

// Reasons of reboot.failed and InhibitReason (decision 10).
const (
	ReasonInhibited     = "inhibited"
	ReasonCommandFailed = "command_failed"
)

// Timing of decisions 7, 8, 9 and 10.
const (
	NoticeInterval = 24 * time.Hour
	FinalWarning   = 15 * time.Minute
	// StaleWarning is how long a shown final warning allows a restart; after it the warning is shown again.
	StaleWarning  = 60 * time.Minute
	RetryInterval = 15 * time.Minute
	GiveUpAfter   = 24 * time.Hour
	// MinUptime is the time since boot (CLOCK_BOOTTIME) below which no restart is attempted (decision 9).
	MinUptime = 10 * time.Minute
	// RequestTimeout is how long an accepted `systemctl reboot` may take before the agent, still running in the same
	// boot, counts it as failed.
	RequestTimeout = 15 * time.Minute
)

// Levels are the warning levels before the restart target, largest first (decision 8).
var Levels = []time.Duration{24 * time.Hour, time.Hour, FinalWarning}

// RebootArgs are the arguments of the restart (decision 8a). `--check-inhibitors=no` because systemctl's own check
// also refuses while another UID has a session, which would keep every signed-in laptop from restarting; the
// manager checks the block inhibitors itself right before. Never --force, -f, -i or --check-inhibitors=yes.
var RebootArgs = []string{"reboot", "--check-inhibitors=no"}

// Performed is the data of reboot.performed; Failed of reboot.failed. Neither names a user.
type (
	Performed struct {
		PendingSince  time.Time `json:"pending_since"`
		DeferralsUsed int       `json:"deferrals_used"`
	}
	Failed struct {
		Reason string `json:"reason"`
	}
)

// Config are the device and policy accessors of the manager.
type Config struct {
	// Path is the state file (StateFile below the agent layout).
	Path string
	// Flag reports whether the operating system asks for a restart.
	Flag func() bool
	// Policy returns the reboot section of the applied bundle; nil when there is none.
	Policy func() *bundle.Reboot
	Now    func() time.Time
	// Uptime returns the time since boot including suspend and the boot ID.
	Uptime func() (time.Duration, string, error)
	// Blocked returns why the device must not restart now (the conditions of decision 9 the agent knows), "" when
	// none holds.
	Blocked func(ctx context.Context) string
	// Inhibitors lists logind's inhibitors (ListInhibitors).
	Inhibitors func(ctx context.Context) ([]Inhibitor, error)
	// Systemctl runs systemctl (reconcile.System.Systemctl); nil: no restart is ever attempted.
	Systemctl func(ctx context.Context, args ...string) (string, int, error)
	// Sessions returns the UIDs that have an active graphical session; Notify shows a notification in the sessions
	// of uid, of every such UID when uid is negative. Nil Notify: nothing is shown (and nothing counted as shown).
	Sessions func(ctx context.Context) ([]int, error)
	Notify   func(ctx context.Context, uid int, summary, body string)
	// Language is desktop.German or desktop.English; Location the zone of the times in the warnings (nil: Local).
	Language func() string
	Location *time.Location
	// Emit spools a device event.
	Emit func(typ string, data any)
}

// Manager owns reboot.json. It is used from the agent's run loop only.
type Manager struct {
	c  Config
	st State
}

// New creates the manager; Start loads its state.
func New(c Config) *Manager {
	if c.Location == nil {
		c.Location = time.Local
	}
	return &Manager{c: c}
}

// Start loads the state at agent start and reports a restart the previous run requested (decision 11):
// reboot.performed when the boot ID changed, nothing when it did not; both clear the request.
func (m *Manager) Start(ctx context.Context) {
	st, err := load(m.c.Path)
	if err != nil {
		slog.WarnContext(ctx, "the reboot state is unreadable; starting afresh", "error", err)
	}
	m.st = st
	if m.st.RestartBootID == "" && m.st.RestartRequestedAt == nil {
		return
	}
	_, boot, err := m.c.Uptime()
	if err != nil {
		slog.WarnContext(ctx, "reading the boot ID failed; the restart request is checked at the next start", "error", err)
		return
	}
	if boot != m.st.RestartBootID && m.st.RestartBootID != "" {
		slog.InfoContext(ctx, "the device restarted as requested", "pending_since", m.st.PendingSince)
		m.emit(protocol.EventRebootPerformed, Performed{PendingSince: m.st.PendingSince, DeferralsUsed: m.st.DeferralsUsed})
	}
	m.st.RestartBootID, m.st.RestartRequestedAt = "", nil
	m.persist(ctx)
}

// Tick evaluates the pending restart once and returns the reboot object of the health report, nil when no restart
// is pending.
func (m *Manager) Tick(ctx context.Context) *protocol.RebootStatus {
	before, _ := json.Marshal(m.st)
	defer func() {
		if after, _ := json.Marshal(m.st); !bytes.Equal(before, after) {
			m.persist(ctx)
		}
	}()
	now := m.c.Now().UTC()
	if !m.c.Flag() {
		if !m.st.PendingSince.IsZero() || m.st.RestartBootID != "" || len(m.st.LastNotified) > 0 {
			if err := remove(m.c.Path); err != nil {
				slog.WarnContext(ctx, "removing the reboot state failed", "error", err)
			}
		}
		m.st = State{}
		before, _ = json.Marshal(m.st)
		return nil
	}
	if m.st.PendingSince.IsZero() {
		m.st.PendingSince = now
	}
	status := &protocol.RebootStatus{PendingSince: m.st.PendingSince, State: StatePending}
	defer func() { status.DeferralsUsed = m.st.DeferralsUsed }()
	p := m.c.Policy()
	if p == nil || (p.Mode != bundle.RebootModeNotify && p.Mode != bundle.RebootModeEnforce) {
		return status
	}
	if !now.Before(m.st.PendingSince.Add(days(p.NotifyAfterDays))) {
		m.notice(ctx, now)
	}
	if len(m.st.LastNotified) > 0 {
		status.State = StateNotified
	}
	if p.Mode == bundle.RebootModeEnforce {
		m.enforce(ctx, now, p, status)
	}
	return status
}

// notice shows the restart notice to every graphical session's UID not told within NoticeInterval (decision 7).
func (m *Manager) notice(ctx context.Context, now time.Time) {
	if m.c.Sessions == nil || m.c.Notify == nil {
		return
	}
	uids, err := m.c.Sessions(ctx)
	if err != nil {
		slog.InfoContext(ctx, "listing the sessions for the restart notice failed", "error", err)
		return
	}
	for uid, at := range m.st.LastNotified {
		if now.Sub(at) >= NoticeInterval {
			delete(m.st.LastNotified, uid)
		}
	}
	t := texts(m.language())
	for _, uid := range uids {
		key := strconv.Itoa(uid)
		if _, told := m.st.LastNotified[key]; told {
			continue
		}
		m.c.Notify(ctx, uid, t.noticeSummary, t.noticeBody)
		if m.st.LastNotified == nil {
			m.st.LastNotified = map[string]time.Time{}
		}
		m.st.LastNotified[key] = now
	}
}

// enforce runs the warning and restart steps of decision 8 and fills status.
func (m *Manager) enforce(ctx context.Context, now time.Time, p *bundle.Reboot, status *protocol.RebootStatus) {
	if m.st.RestartRequestedAt != nil {
		if now.Before(m.st.RestartRequestedAt.Add(RequestTimeout)) {
			status.State = StateScheduled
			return
		}
		slog.WarnContext(ctx, "the requested restart did not happen", "requested_at", m.st.RestartRequestedAt)
		m.st.RestartBootID, m.st.RestartRequestedAt = "", nil
		m.fail(ctx, now, ReasonCommandFailed)
	}
	base := m.st.PendingSince.Add(days(p.DeadlineDays))
	if m.st.DeferredUntil.After(base) {
		base = m.st.DeferredUntil
	}
	target := Target(base, now, p.Windows)
	if !m.st.Warned.Target.Equal(target) {
		m.st.Warned = Warned{Target: target}
		m.st.FinalWarnedAt = nil
	}
	m.warn(ctx, now, p)
	due := target
	if f := m.st.FinalWarnedAt; f != nil && f.Add(FinalWarning).After(due) {
		due = f.Add(FinalWarning)
	}
	status.DueAt = &due
	status.State = StateScheduled
	if m.st.InhibitedSince != nil {
		status.State = StateInhibited
	}
	f := m.st.FinalWarnedAt
	if f == nil || now.Before(due) || now.After(f.Add(StaleWarning)) {
		return
	}
	if len(p.Windows) > 0 {
		if _, open := reconcile.WindowOpening(p.Windows, now); !open {
			return
		}
	}
	if m.st.RetryAt != nil && now.Before(*m.st.RetryAt) {
		return
	}
	if !m.restart(ctx, now) {
		if m.st.InhibitedSince != nil {
			status.State = StateInhibited
		} else {
			status.State = StateBlocked
		}
	}
}

// warn shows the warnings of decision 8 steps 1 and 2.
func (m *Manager) warn(ctx context.Context, now time.Time, p *bundle.Reboot) {
	show := time.Duration(-1)
	for _, level := range Levels {
		if !now.Before(m.st.Warned.Target.Add(-level)) && !slices.Contains(m.st.Warned.Levels, level) {
			m.st.Warned.Levels = append(m.st.Warned.Levels, level)
			show = level
		}
	}
	switch {
	case show == FinalWarning:
		m.st.FinalWarnedAt = &now
	case show < 0 && m.st.FinalWarnedAt != nil && now.After(m.st.FinalWarnedAt.Add(StaleWarning)):
		show = FinalWarning
		m.st.FinalWarnedAt = &now
	case show < 0:
		return
	}
	at := m.st.Warned.Target
	if show == FinalWarning && now.Add(FinalWarning).After(at) {
		at = now.Add(FinalWarning)
	}
	slog.InfoContext(ctx, "restart warning", "level", show, "restart_at", at)
	if m.c.Notify != nil {
		t := texts(m.language())
		m.c.Notify(ctx, -1, t.warningSummary, t.warningBody(at.In(m.c.Location), max(0, p.MaxDeferrals-m.st.DeferralsUsed)))
	}
}

// restart carries out decision 8a at the restart moment and reports whether the restart was requested.
func (m *Manager) restart(ctx context.Context, now time.Time) bool {
	if m.c.Systemctl == nil {
		return false
	}
	up, boot, err := m.c.Uptime()
	switch {
	case err != nil:
		slog.WarnContext(ctx, "restart held: reading the uptime failed", "error", err)
		return false
	case up < MinUptime:
		slog.InfoContext(ctx, "restart held: the device started less than 10 minutes ago")
		return false
	}
	if reason := m.c.Blocked(ctx); reason != "" {
		slog.InfoContext(ctx, "restart held", "reason", reason)
		return false
	}
	list, err := m.c.Inhibitors(ctx)
	if err != nil {
		slog.WarnContext(ctx, "restart held: the logind inhibitors could not be listed", "error", err)
		return false
	}
	if i, ok := blocking(list); ok {
		slog.InfoContext(ctx, "restart held by an inhibitor", "who", i.Who, "why", i.Why, "mode", i.Mode)
		m.fail(ctx, now, ReasonInhibited)
		return false
	}
	m.st.RestartBootID, m.st.RestartRequestedAt = boot, &now
	// Written before the call: reboot.performed is derived from it after the restart, never spooled before.
	if err := save(m.c.Path, m.st); err != nil {
		slog.ErrorContext(ctx, "restart held: saving the reboot state failed", "error", err)
		m.st.RestartBootID, m.st.RestartRequestedAt = "", nil
		return false
	}
	slog.WarnContext(ctx, "restarting the device for the pending operating system restart", "pending_since", m.st.PendingSince)
	out, exit, err := m.c.Systemctl(ctx, RebootArgs...)
	if err != nil || exit != 0 {
		slog.ErrorContext(ctx, "systemctl reboot failed", "exit", exit, "error", err, "output", out)
		m.st.RestartBootID, m.st.RestartRequestedAt = "", nil
		m.fail(ctx, now, ReasonCommandFailed)
		return false
	}
	m.st.InhibitedSince, m.st.InhibitReason, m.st.RetryAt = nil, "", nil
	return true
}

// fail records a prevented restart and gives up after GiveUpAfter (decision 10): reboot.failed and a new restart
// moment a day later, which is not a user deferral.
func (m *Manager) fail(ctx context.Context, now time.Time, reason string) {
	if m.st.InhibitedSince == nil {
		m.st.InhibitedSince = &now
	}
	m.st.InhibitReason = reason
	retry := now.Add(RetryInterval)
	m.st.RetryAt = &retry
	if now.Sub(*m.st.InhibitedSince) < GiveUpAfter {
		return
	}
	slog.WarnContext(ctx, "giving up the restart for a day", "reason", reason, "since", m.st.InhibitedSince)
	m.emit(protocol.EventRebootFailed, Failed{Reason: reason})
	m.st.InhibitedSince, m.st.InhibitReason, m.st.RetryAt = nil, "", nil
	m.st.DeferredUntil = now.Add(GiveUpAfter)
}

// emit spools an event only while the applied bundle carries a reboot section (decision 12).
func (m *Manager) emit(typ string, data any) {
	if m.c.Emit != nil && m.c.Policy() != nil {
		m.c.Emit(typ, data)
	}
}

func (m *Manager) persist(ctx context.Context) {
	if err := save(m.c.Path, m.st); err != nil {
		slog.ErrorContext(ctx, "saving the reboot state failed", "error", err)
	}
}

func (m *Manager) language() string {
	if m.c.Language == nil {
		return ""
	}
	return m.c.Language()
}

// Target is the restart target of decision 8 for base = max(deadline, deferred_until): base itself without windows;
// otherwise the first window opening at or after base, and once now passed base the opening now lies in or the next
// one. While now is inside the opening the target stays that opening's start, so the warnings shown for it hold.
func Target(base, now time.Time, windows []bundle.SoftwareWindow) time.Time {
	if len(windows) == 0 {
		return base
	}
	if !now.Before(base) {
		if start, open := reconcile.WindowOpening(windows, now); open {
			if start.Before(base) {
				return base
			}
			return start
		}
		next, _ := reconcile.NextWindowOpening(windows, now)
		return next
	}
	if _, open := reconcile.WindowOpening(windows, base); open {
		return base
	}
	next, _ := reconcile.NextWindowOpening(windows, base)
	return next
}

func days(n int) time.Duration { return time.Duration(n) * 24 * time.Hour }
