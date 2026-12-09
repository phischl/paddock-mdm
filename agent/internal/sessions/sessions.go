// Package sessions reads the user sessions of logind through loginctl (plan M3b decisions 10 and 11) and tells
// directory users from local accounts. It reads session IDs, user names, UIDs, session classes, types, states and
// start times only, never process, command or session content.
package sessions

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// FirstDirectoryUID is the lowest UID of a directory user; local accounts below it are never treated as directory
// users (plan M3b decisions 8 and 10). Himmelblau derives UIDs far above it.
const FirstDirectoryUID = 60000

// Session is one logind session.
type Session struct {
	ID    string
	UID   int
	User  string
	Class string // user, user-early, …, greeter, lock-screen, manager, background
	// Type is the session type: wayland, x11, tty, mir or unspecified (plan M8e decision 28).
	Type string
	// State is the session state: active (in the foreground of its seat), online or closing.
	State string
	// Seat is the seat of the session ("seat0"); empty for a session without one (ssh, background).
	Seat string
	// Started is the start of the session as logind reports it (Timestamp); zero when it could not be read.
	Started time.Time
}

// Loginctl runs loginctl (reconcile.System.Loginctl).
type Loginctl func(ctx context.Context, args ...string) (stdout string, exit int, err error)

// List returns the sessions of logind. It reads the IDs from `list-sessions --no-legend` and the properties from
// one `show-session`, which works alike on systemd 255 (Ubuntu 24.04, no JSON with the session class) and 259.
func List(ctx context.Context, loginctl Loginctl) ([]Session, error) {
	out, exit, err := loginctl(ctx, "list-sessions", "--no-legend")
	if err == nil && exit != 0 {
		err = fmt.Errorf("loginctl list-sessions: exit %d", exit)
	}
	if err != nil {
		return nil, err
	}
	ids, err := parseList(out)
	if err != nil {
		return nil, err
	}
	if len(ids) == 0 {
		return nil, nil
	}
	args := append([]string{"show-session"}, ids...)
	out, exit, err = loginctl(ctx, append(args, "-p", "Id", "-p", "Name", "-p", "User", "-p", "Class", "-p", "Type", "-p", "State", "-p", "Seat", "-p", "Timestamp")...)
	if err == nil && exit != 0 {
		err = fmt.Errorf("loginctl show-session: exit %d", exit) // a session ended in between: the next pass retries
	}
	if err != nil {
		return nil, err
	}
	return parseShow(out)
}

// parseList returns the session IDs of `loginctl list-sessions --no-legend`. Every non-empty line must start with a
// session ID and a numeric UID: a foreign line, such as an NSS module's log line on stdout (PDK-892), is an error,
// never a session ID.
func parseList(out string) ([]string, error) {
	var ids []string
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) < 3 || !sessionID.MatchString(f[0]) {
			return nil, fmt.Errorf("loginctl list-sessions: unexpected line %q", clip(line))
		}
		if _, err := strconv.ParseUint(f[1], 10, 32); err != nil {
			return nil, fmt.Errorf("loginctl list-sessions: unexpected line %q", clip(line))
		}
		ids = append(ids, f[0])
	}
	return ids, nil
}

// sessionID is the form of a logind session ID ("2", "c1").
var sessionID = regexp.MustCompile(`^[A-Za-z0-9]+$`)

// clip bounds a line quoted in an error.
func clip(s string) string {
	const limit = 200
	if len(s) <= limit {
		return s
	}
	return s[:limit] + "…"
}

// parseShow parses the property blocks of `loginctl show-session`, separated by empty lines. A non-empty line that
// is not a property (PDK-892) makes the whole output an error.
func parseShow(out string) ([]Session, error) {
	var list []Session
	var cur Session
	flush := func() {
		if cur.ID != "" {
			list = append(list, cur)
		}
		cur = Session{}
	}
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			flush()
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || !propertyName.MatchString(k) {
			return nil, fmt.Errorf("loginctl show-session: unexpected line %q", clip(line))
		}
		switch k {
		case "Id":
			cur.ID = v
		case "Name":
			cur.User = v
		case "User":
			cur.UID, _ = strconv.Atoi(v)
		case "Class":
			cur.Class = v
		case "Type":
			cur.Type = v
		case "State":
			cur.State = v
		case "Seat":
			cur.Seat = v
		case "Timestamp":
			cur.Started = parseTimestamp(v)
		}
	}
	flush()
	return list, sc.Err()
}

// propertyName is the form of a logind property name ("Id", "LockedHint").
var propertyName = regexp.MustCompile(`^[A-Z][A-Za-z]*$`)

// timestampLayout is how loginctl prints a timestamp property ("Sat 2026-10-17 10:15:02 CEST").
const timestampLayout = "Mon 2006-01-02 15:04:05 MST"

// parseTimestamp reads a loginctl timestamp in the device's time zone, whose abbreviations loginctl prints; the zero
// time when it cannot be read.
func parseTimestamp(v string) time.Time {
	t, err := time.ParseInLocation(timestampLayout, strings.TrimSpace(v), time.Local)
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}

// LocalUIDs parses /etc/passwd into name → UID; it parses /etc/group into name → GID as well (the same first three
// fields).
func LocalUIDs(passwd []byte) map[string]int {
	out := map[string]int{}
	sc := bufio.NewScanner(bytes.NewReader(passwd))
	for sc.Scan() {
		f := strings.Split(sc.Text(), ":")
		if len(f) < 3 || strings.HasPrefix(f[0], "#") {
			continue
		}
		if uid, err := strconv.Atoi(f[2]); err == nil {
			out[f[0]] = uid
		}
	}
	return out
}

// IsDirectoryUser reports whether a session is a user session of a directory user: a session of class user (never
// a greeter, lock screen or service manager — the GDM greeter of Ubuntu 26.04 runs as a dynamic user with a UID above
// 60000) whose UID is ≥ FirstDirectoryUID or whose user is not in /etc/passwd, and that is no break-glass account
// (plan M3b decision 10).
func IsDirectoryUser(s Session, local map[string]int, breakGlass []string) bool {
	if !strings.HasPrefix(s.Class, "user") {
		return false
	}
	for _, b := range breakGlass {
		if s.User == b {
			return false
		}
	}
	if s.UID >= FirstDirectoryUID {
		return true
	}
	_, isLocal := local[s.User]
	return !isLocal
}

// ReportInterval is how often a user's login is reported at most (plan M3b decision 11).
const ReportInterval = 24 * time.Hour

// sessionKey is the key of a reported session in the seen map of NewSessionLogins: the user and the session ID,
// separated by a NUL that neither may contain (plan M8d decision 17).
func sessionKey(s Session) string { return s.User + "\x00" + s.ID }

// NewSessionLogins returns every session of a directory user that was not reported yet and records it in seen; the
// entries of sessions that are gone are pruned, so that a later session with a reused ID is reported again. It is the
// rule while the organization records its login history (bundle.LoginSpec.ReportEverySession).
func NewSessionLogins(sessions []Session, local map[string]int, seen map[string]time.Time, now time.Time) []Session {
	current := map[string]bool{}
	for _, s := range sessions {
		current[sessionKey(s)] = true
	}
	for key := range seen {
		if strings.Contains(key, "\x00") && !current[key] {
			delete(seen, key)
		}
	}
	var out []Session
	for _, s := range sessions {
		if !IsDirectoryUser(s, local, nil) {
			continue
		}
		if _, ok := seen[sessionKey(s)]; ok {
			continue
		}
		seen[sessionKey(s)] = now
		out = append(out, s)
	}
	return out
}

// NewLogins returns one session of each directory user that was not reported within ReportInterval and records the
// users in seen (username → last report); entries older than ReportInterval are pruned. Local accounts are never
// reported.
func NewLogins(sessions []Session, local map[string]int, seen map[string]time.Time, now time.Time) []Session {
	for user, at := range seen {
		if now.Sub(at) >= ReportInterval {
			delete(seen, user)
		}
	}
	var out []Session
	for _, s := range sessions {
		if !IsDirectoryUser(s, local, nil) {
			continue
		}
		if _, ok := seen[s.User]; ok {
			continue
		}
		seen[s.User] = now
		out = append(out, s)
	}
	return out
}

// Reasons a session is not reported as a login; SkipReason returns the first two, the caller knows the third.
const (
	SkipNotUserSession  = "not a user session"
	SkipLocalAccount    = "local account"
	SkipAlreadyReported = "already reported"
)

// SkipReason says why a session is no directory user's login ("" when it is one), so that a login that never shows
// up on the server can be told apart from one that was seen and deliberately skipped (PDK-774).
func SkipReason(s Session, local map[string]int) string {
	if !strings.HasPrefix(s.Class, "user") {
		return SkipNotUserSession
	}
	if !IsDirectoryUser(s, local, nil) {
		return SkipLocalAccount
	}
	return ""
}

// SkipLog remembers the skipped sessions that were logged, so that a skip is logged once per session and reason and
// not on every poll. The zero value is ready.
type SkipLog struct {
	logged map[string]string
}

// Fresh returns the sessions whose skip with the given reason was not logged yet, and forgets the sessions that are
// gone, so that a later session with a reused ID is logged again.
func (l *SkipLog) Fresh(all []Session, reasons map[string]string) []Session {
	if l.logged == nil {
		l.logged = map[string]string{}
	}
	current := map[string]bool{}
	for _, s := range all {
		current[sessionKey(s)] = true
	}
	for key := range l.logged {
		if !current[key] {
			delete(l.logged, key)
		}
	}
	var out []Session
	for _, s := range all {
		key := sessionKey(s)
		reason, skipped := reasons[key]
		if !skipped || l.logged[key] == reason {
			continue
		}
		l.logged[key] = reason
		out = append(out, s)
	}
	return out
}

// Key is the identifier of a session in the reasons map of SkipLog.Fresh.
func Key(s Session) string { return sessionKey(s) }
