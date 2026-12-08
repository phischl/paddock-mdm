// Package reboot is the agent's reboot manager (ADR 0058, plan M20 decisions 5–13): it records since when the
// operating system asks for a restart (/var/run/reboot-required), tells the users of the device under a reboot policy
// and, only in mode enforce, restarts the device after its deadline, inside its maintenance window and 15 to 60
// minutes after a shown final warning. Without a reboot section in the applied bundle it only tracks the pending
// time (default off). It never restarts past a logind block inhibitor and never forces a restart; an unreachable
// server neither triggers nor prevents a restart (design contract 8). The deferral channel (self-service socket,
// notification action) lives in deferral.go.
package reboot

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"slices"
	"strconv"
	"sync"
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
	// of uid and reports whether one of them showed it. Nil Sessions or Notify: nothing is shown, nobody counts as
	// warned, and no restart happens.
	Sessions func(ctx context.Context) ([]int, error)
	Notify   func(ctx context.Context, uid int, summary, body string) bool
	// NotifyLater is Notify for a warning that offers the button label: it returns once the notification is shown
	// (not when it is answered) and calls onLater, from its own goroutine, when the user presses the button. Nil: the
	// warning is shown through Notify, without a button.
	NotifyLater func(ctx context.Context, uid int, summary, body, label string, onLater func()) bool
	// ReportOnly reports whether the applied bundle is report-only: then no warning is shown and no restart happens.
	ReportOnly func() bool
	// Language is desktop.German or desktop.English; Location the zone of the times in the warnings (nil: Local).
	Language func() string
	Location *time.Location
	// Emit spools a device event.
	Emit func(typ string, data any)
}

// Manager owns reboot.json. The agent's run loop drives it; the self-service socket and the notification buttons
// reach it through Defer and View, so every entry point holds mu.
type Manager struct {
	c  Config
	mu sync.Mutex
	st State
	// last is the status of the latest Tick, which View reports between ticks.
	last *protocol.RebootStatus
	// unresolved is a restart request of an earlier run whose boot could not be compared yet (Uptime failed).
	unresolved bool
}

// New creates the manager; Start loads its state.
func New(c Config) *Manager {
	if c.Location == nil {
		c.Location = time.Local
	}
	return &Manager{c: c}
}

// Start loads the state at agent start and resolves a restart the previous run requested (decision 11).
func (m *Manager) Start(ctx context.Context) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, err := load(m.c.Path)
	if err != nil {
		slog.WarnContext(ctx, "the reboot state is unreadable; starting afresh", "error", err)
	}
	m.st = st
	m.unresolved = m.st.RestartBootID != "" || m.st.RestartRequestedAt != nil
	m.resolveRequest(ctx)
}

// resolveRequest compares the boot of an earlier run's restart request with the current one: a new boot reports
// reboot.performed and starts the state afresh, the same boot only drops the request. It reports whether nothing is
// left unresolved; an unreadable boot ID keeps the request for the next tick.
func (m *Manager) resolveRequest(ctx context.Context) bool {
	if !m.unresolved {
		return true
	}
	_, boot, err := m.c.Uptime()
	if err != nil {
		slog.WarnContext(ctx, "reading the boot ID failed; the restart request is checked again", "error", err)
		return false
	}
	m.unresolved = false
	if m.st.RestartBootID != "" && boot != m.st.RestartBootID {
		slog.InfoContext(ctx, "the device restarted as requested", "pending_since", m.st.PendingSince)
		m.emit(protocol.EventRebootPerformed, Performed{PendingSince: m.st.PendingSince, DeferralsUsed: m.st.DeferralsUsed})
		// Nothing of the restart that happened carries over: a flag raised again after the boot is a new pending
		// restart from its own first sighting (decision 6), so it cannot restart the device at once, nor in a loop.
		m.st = State{}
	} else {
		m.st.RestartBootID, m.st.RestartRequestedAt = "", nil
	}
	m.persist(ctx)
	return true
}

// Tick evaluates the pending restart once and returns the reboot object of the health report, nil when no restart
// is pending.
func (m *Manager) Tick(ctx context.Context) *protocol.RebootStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	status := m.tick(ctx)
	m.last = status
	return status
}

func (m *Manager) tick(ctx context.Context) *protocol.RebootStatus {
	if !m.resolveRequest(ctx) {
		// The state stays as it is, flag or not, until the request is resolved; nothing is attempted meanwhile.
		if m.st.PendingSince.IsZero() {
			return nil
		}
		return &protocol.RebootStatus{PendingSince: m.st.PendingSince, DeferralsUsed: m.st.DeferralsUsed, State: StateBlocked}
	}
	before, _ := json.Marshal(m.st)
	defer func() {
		if after, _ := json.Marshal(m.st); !bytes.Equal(before, after) {
			m.persist(ctx)
		}
	}()
	now := m.c.Now().UTC()
	if !m.c.Flag() {
		if err := remove(m.c.Path); err != nil {
			slog.WarnContext(ctx, "removing the reboot state failed", "error", err)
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
	if m.c.ReportOnly != nil && m.c.ReportOnly() {
		// A report-only bundle never lets the device restart: no warning announces a restart that will not come.
		status.State = StateBlocked
		return
	}
	if m.st.RestartRequestedAt != nil {
		if now.Before(m.st.RestartRequestedAt.Add(RequestTimeout)) {
			status.State = StateScheduled
			return
		}
		slog.WarnContext(ctx, "the requested restart did not happen", "requested_at", m.st.RestartRequestedAt)
		m.st.RestartBootID, m.st.RestartRequestedAt = "", nil
		m.fail(ctx, now, ReasonCommandFailed)
	}
	target := m.target(now, p)
	if !m.st.Warned.Target.Equal(target) {
		m.st.Warned = Warned{Target: target}
		m.clearFinalWarning()
	}
	m.warn(ctx, now, p)
	status.State = StateScheduled
	if m.st.InhibitedSince != nil {
		status.State = StateInhibited
	}
	defer func() { status.DueAt = m.due() }()
	f := m.st.FinalWarnedAt
	if f == nil || now.Before(*m.due()) || now.After(f.Add(StaleWarning)) {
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
	if state := m.restart(ctx, now, p); state != "" {
		status.State = state
		if state == StateBlocked && m.st.InhibitedSince != nil {
			status.State = StateInhibited
		}
	}
}

// target is the restart target of decision 8 for the deadline or the latest deferral, whichever is later.
func (m *Manager) target(now time.Time, p *bundle.Reboot) time.Time {
	base := m.st.PendingSince.Add(days(p.DeadlineDays))
	if m.st.DeferredUntil.After(base) {
		base = m.st.DeferredUntil
	}
	return Target(base, now, p.Windows)
}

// due is the restart moment of decision 8: the target, or 15 minutes after the final warning when that is later.
func (m *Manager) due() *time.Time {
	due := m.st.Warned.Target
	if f := m.st.FinalWarnedAt; f != nil && f.Add(FinalWarning).After(due) {
		due = f.Add(FinalWarning)
	}
	return &due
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
	case show == FinalWarning, show < 0 && m.st.FinalWarnedAt != nil && now.After(m.st.FinalWarnedAt.Add(StaleWarning)):
		m.finalWarning(ctx, now, p)
	case show > 0:
		slog.InfoContext(ctx, "restart warning", "level", show, "restart_at", m.st.Warned.Target)
		m.show(ctx, p, m.st.Warned.Target)
	}
}

// finalWarning shows the 15-minute warning and records when, at which boot time and to whom it was shown: the
// restart waits 15 minutes of wall clock and of boot time after it and needs every signed-in user among those it
// reached (ADR 0058 decision 3 (c)).
func (m *Manager) finalWarning(ctx context.Context, now time.Time, p *bundle.Reboot) {
	m.clearFinalWarning()
	m.st.FinalWarnedAt = &now
	if up, boot, err := m.c.Uptime(); err == nil {
		m.st.FinalWarnedBoot, m.st.FinalWarnedUptime = boot, up
	}
	at := *m.due()
	slog.InfoContext(ctx, "restart warning", "level", FinalWarning, "restart_at", at)
	m.st.FinalWarnedUIDs = m.show(ctx, p, at)
}

func (m *Manager) clearFinalWarning() {
	m.st.FinalWarnedAt, m.st.FinalWarnedUIDs, m.st.FinalWarnedBoot, m.st.FinalWarnedUptime = nil, nil, "", 0
}

// show sends the warning naming at to every graphical session's UID and returns the UIDs it reached.
func (m *Manager) show(ctx context.Context, p *bundle.Reboot, at time.Time) []int {
	if m.c.Sessions == nil || m.c.Notify == nil {
		return nil
	}
	uids, err := m.c.Sessions(ctx)
	if err != nil {
		slog.WarnContext(ctx, "listing the sessions for the restart warning failed", "error", err)
		return nil
	}
	t := texts(m.language())
	body := t.warningBody(at.In(m.c.Location), max(0, p.MaxDeferrals-m.st.DeferralsUsed))
	var reached []int
	for _, uid := range uids {
		if m.warnUser(ctx, uid, t, body, p) {
			reached = append(reached, uid)
		}
	}
	return reached
}

// restart carries out decision 8a at the restart moment. It returns "" when the restart was requested, else the
// state of the health report: scheduled when the final warning has to be shown again or its 15 minutes of boot time
// have not passed, blocked or inhibited when the restart is held off.
func (m *Manager) restart(ctx context.Context, now time.Time, p *bundle.Reboot) string {
	if m.c.Systemctl == nil || m.c.Sessions == nil {
		return StateBlocked
	}
	up, boot, err := m.c.Uptime()
	switch {
	case err != nil:
		slog.WarnContext(ctx, "restart held: reading the uptime failed", "error", err)
		return StateBlocked
	case up < MinUptime:
		slog.InfoContext(ctx, "restart held: the device started less than 10 minutes ago")
		return StateBlocked
	case boot != m.st.FinalWarnedBoot:
		slog.InfoContext(ctx, "the final restart warning has no boot time; showing it again")
		m.finalWarning(ctx, now, p)
		return StateScheduled
	case up < m.st.FinalWarnedUptime+FinalWarning:
		// The wall clock stepped forward since the warning; the user still gets 15 minutes.
		return StateScheduled
	}
	uids, err := m.c.Sessions(ctx)
	if err != nil {
		slog.WarnContext(ctx, "restart held: the sessions could not be listed", "error", err)
		return StateBlocked
	}
	if slices.ContainsFunc(uids, func(uid int) bool { return !slices.Contains(m.st.FinalWarnedUIDs, uid) }) {
		slog.InfoContext(ctx, "a signed-in user has not seen the final restart warning; showing it again")
		m.finalWarning(ctx, now, p)
		return StateScheduled
	}
	if reason := m.c.Blocked(ctx); reason != "" {
		slog.InfoContext(ctx, "restart held", "reason", reason)
		return StateBlocked
	}
	list, err := m.c.Inhibitors(ctx)
	if err != nil {
		slog.WarnContext(ctx, "restart held: the logind inhibitors could not be listed", "error", err)
		return StateBlocked
	}
	if i, ok := blocking(list); ok {
		slog.InfoContext(ctx, "restart held by an inhibitor", "who", i.Who, "why", i.Why, "mode", i.Mode)
		m.fail(ctx, now, ReasonInhibited)
		return StateInhibited
	}
	m.st.RestartBootID, m.st.RestartRequestedAt = boot, &now
	// Written before the call: reboot.performed is derived from it after the restart, never spooled before.
	if err := save(m.c.Path, m.st); err != nil {
		slog.ErrorContext(ctx, "restart held: saving the reboot state failed", "error", err)
		m.st.RestartBootID, m.st.RestartRequestedAt = "", nil
		return StateBlocked
	}
	slog.WarnContext(ctx, "restarting the device for the pending operating system restart", "pending_since", m.st.PendingSince)
	out, exit, err := m.c.Systemctl(ctx, RebootArgs...)
	switch {
	case err != nil:
		// systemctl did not finish (the shutdown may stop it after logind accepted the restart): the request stays,
		// so the next start reports reboot.performed; RequestTimeout counts a restart that did not come as failed.
		slog.WarnContext(ctx, "systemctl reboot did not finish", "error", err)
	case exit != 0:
		slog.ErrorContext(ctx, "systemctl reboot failed", "exit", exit, "output", out)
		m.st.RestartBootID, m.st.RestartRequestedAt = "", nil
		m.fail(ctx, now, ReasonCommandFailed)
		return StateInhibited
	}
	m.st.InhibitedSince, m.st.InhibitReason, m.st.RetryAt = nil, "", nil
	return ""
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
