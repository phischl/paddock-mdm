package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/phischl/paddock-mdm/agent/internal/getent"
	"github.com/phischl/paddock-mdm/agent/internal/sessions"
	"github.com/phischl/paddock-mdm/agent/internal/state"
	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/pkg/protocol"
)

// SessionPoll is the interval at which the agent reads the logind sessions for session.login (plan M3b decision
// 11). Polling `loginctl` instead of a D-Bus subscription keeps the agent free of a D-Bus library (plan freedom).
const SessionPoll = 10 * time.Second

// trackSessions reports a directory user's login once per user per 24 h (session.login, username and time only), or
// every session start while the organization records its login history (plan M8d decision 17). Without a login
// resource there are no directory users to report.
func (a *Agent) trackSessions(ctx context.Context) {
	spec, ok := a.loginSpec()
	domain := spec.Himmelblau.Domain
	if a.d.Sys == nil || a.st.Status != state.StatusActive || !ok || domain == "" {
		return
	}
	list, err := sessions.List(ctx, a.d.Sys.Loginctl)
	if err != nil {
		slog.DebugContext(ctx, "listing sessions failed", "error", err)
		return
	}
	passwd, _, err := a.d.Sys.ReadFile("/etc/passwd")
	if err != nil {
		slog.WarnContext(ctx, "reading /etc/passwd failed", "error", err)
		return
	}
	if a.st.SessionsReported == nil {
		a.st.SessionsReported = map[string]time.Time{}
	}
	now := a.d.Now().UTC()
	before := len(a.st.SessionsReported)
	local := sessions.LocalUIDs(passwd)
	var logins []sessions.Session
	if spec.ReportEverySession {
		logins = sessions.NewSessionLogins(list, local, a.st.SessionsReported, now)
	} else {
		logins = sessions.NewLogins(list, local, a.st.SessionsReported, now)
	}
	a.logSkippedSessions(ctx, list, logins, local)
	for _, s := range logins {
		// The user name stays out of this line: a UPN that does not resolve must not leak it.
		slog.InfoContext(ctx, "directory session found", "uid", s.UID, "session_id", s.ID, "class", s.Class, "type", s.Type, "seat", s.Seat)
		upn, err := a.upn(ctx, s, domain)
		if err != nil {
			// The error names the user and carries getent's passwd output, which stays out of the log.
			slog.WarnContext(ctx, "session.login not reported: no UPN for the session's user", "uid", s.UID)
			continue
		}
		at := now
		if spec.ReportEverySession && !s.Started.IsZero() && !s.Started.After(now) {
			at = s.Started
		}
		slog.InfoContext(ctx, "session.login queued for reporting", sessionAttrs(s)...)
		a.event(protocol.EventSessionLogin, protocol.SessionLogin{Username: upn, At: at}) // persists the state
	}
	if len(logins) == 0 && len(a.st.SessionsReported) != before {
		a.saveState() // pruned
	}
}

func sessionAttrs(s sessions.Session) []any {
	return []any{"user", s.User, "session_id", s.ID, "class", s.Class, "type", s.Type, "seat", s.Seat}
}

// logSkippedSessions logs once per session and reason why a session of the poll is no login to report. The sessions
// of logins are the new ones of this poll and are logged as found. The lines carry the UID, not the user name: a
// skipped session may belong to a user whose UPN never resolved.
func (a *Agent) logSkippedSessions(ctx context.Context, list, logins []sessions.Session, local map[string]int) {
	reasons := map[string]string{}
	for _, s := range list {
		reason := sessions.SkipReason(s, local)
		if reason == "" {
			reason = sessions.SkipAlreadyReported
		}
		reasons[sessions.Key(s)] = reason
	}
	for _, s := range logins {
		delete(reasons, sessions.Key(s))
	}
	for _, s := range a.skippedSessions.Fresh(list, reasons) {
		slog.InfoContext(ctx, "session not reported", "uid", s.UID, "session_id", s.ID, "class", s.Class, "type", s.Type, "seat", s.Seat, "reason", reasons[sessions.Key(s)])
	}
}

// upn returns the Paddock username (UPN) of a directory user's session. Himmelblau names the users of its domain by
// their short name (the part before @), and Paddock, device_user_seen and the affected-device rule of locks know the
// UPN: the candidate name@domain counts only if NSS (Himmelblau) resolves it to the session's UID. Himmelblau answers
// for any name, but derives every UID from the name (plan M5a step 0a): only the session user's own name matches.
func (a *Agent) upn(ctx context.Context, s sessions.Session, domain string) (string, error) {
	if strings.Contains(s.User, "@") {
		return s.User, nil
	}
	candidate := s.User + "@" + domain
	out, exit, err := a.d.Sys.Getent(ctx, "passwd", candidate)
	if err != nil {
		return "", fmt.Errorf("getent passwd %s: %w", candidate, err)
	}
	if exit != 0 {
		return "", fmt.Errorf("%s does not resolve to UID %d (getent exit %d)", candidate, s.UID, exit)
	}
	pw, err := getent.ParsePasswd(out)
	if err != nil {
		return "", fmt.Errorf("getent passwd %s: %w", candidate, err)
	}
	if int64(pw.UID) != int64(s.UID) {
		return "", fmt.Errorf("%s does not resolve to UID %d (getent UID %d)", candidate, s.UID, pw.UID)
	}
	return candidate, nil
}

// loginSpec is the login resource of the applied bundle; false without one.
func (a *Agent) loginSpec() (bundle.LoginSpec, bool) {
	if a.current == nil {
		return bundle.LoginSpec{}, false
	}
	for _, r := range a.current.Resources {
		var spec bundle.LoginSpec
		if r.Type == bundle.TypeLogin && json.Unmarshal(r.Spec, &spec) == nil {
			return spec, true
		}
	}
	return bundle.LoginSpec{}, false
}
