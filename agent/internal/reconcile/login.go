package reconcile

import (
	"bufio"
	"bytes"
	"context"
	_ "embed" // the Himmelblau repository key
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/phischl/paddock-mdm/agent/internal/sessions"
	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/pkg/policy"
	"github.com/phischl/paddock-mdm/pkg/protocol"
)

// Files of the login reconciler.
const (
	HimmelblauConf    = "/etc/himmelblau/himmelblau.conf"
	DenyList          = "/etc/paddock/login-deny"
	himmelblauKeyring = "/etc/apt/keyrings/himmelblau.gpg"
	himmelblauSource  = "/etc/apt/sources.list.d/paddock-himmelblau.list"
	commonAuth        = "/etc/pam.d/common-auth"
	commonAccount     = "/etc/pam.d/common-account"
	// HimmelblaudSocketDropIn makes systemd remove /run/himmelblaud/socket whenever himmelblaud.socket stops
	// (PDK-1126). Himmelblau 4.0.8's socket unit keeps the node, and the socket stops with the daemon (PartOf), e.g.
	// during the shield's hold around package transactions (PDK-983): pam_himmelblau then writes "connection refused"
	// to the stdout of every PAM caller, while a missing node fails silently.
	HimmelblaudSocketDropIn = "/etc/systemd/system/himmelblaud.socket.d/90-paddock.conf"
)

// HimmelblauSocketDropIns are HimmelblaudSocketDropIn and the same drop-in for the daemon's other two socket units,
// which stop with it and keep task_sock and broker_sock the same way. Only RemoveOnStop is set: every other setting
// stays Himmelblau's.
var HimmelblauSocketDropIns = []string{HimmelblaudSocketDropIn, "/etc/systemd/system/himmelblaud-tasks.socket.d/90-paddock.conf",
	"/etc/systemd/system/himmelblaud-broker.socket.d/90-paddock.conf"}

var himmelblaudSocketDropIn = []byte("# Managed by Paddock. Do not edit: local changes are reverted.\n[Socket]\nRemoveOnStop=yes\n")

// LoginManagedFiles are the identity files the login reconciler writes; the integrity check judges them through a
// FileGuard (plan M5a amendment 2026-11-17 f).
var LoginManagedFiles = append([]string{HimmelblauConf, DenyList}, HimmelblauSocketDropIns...)

// FileGuard keeps the integrity baseline of the LoginManagedFiles: it only ever learns their content from Paddock,
// never from the disk (plan M5a amendment 2026-11-17 f).
type FileGuard interface {
	// Expect records the content Paddock wrote to path before this agent start as its baseline when the baseline has
	// none yet.
	Expect(path string, content []byte)
	// BeforeWrite reports a change of path made outside Paddock since Paddock's last write.
	BeforeWrite(path string)
	// Written records the content Paddock wrote to path; nil means Paddock removed it.
	Written(path string, content []byte)
}

// The PAM lines the pam-auth-update profile paddock-deny of the paddock-agent package produces (plan M3b decision
// 9); the agent verifies them and never edits PAM files.
const (
	DenyAuthLine    = "auth requisite pam_listfile.so item=user sense=deny file=/etc/paddock/login-deny onerr=succeed"
	DenyAccountLine = "account required pam_listfile.so item=user sense=deny file=/etc/paddock/login-deny onerr=succeed"
)

// himmelblauKey is the repository signing key "Himmelblau Build (2025)", fingerprint
// E87F D8D4 63A5 E481 4B9C DBA9 0CC0 D400 2C42 5E03 (binary OpenPGP, checked by TestHimmelblauKeyFingerprint).
//
//go:embed himmelblau.gpg
var himmelblauKey []byte

// HimmelblauPackages is the upstream installer's selection for a GDM desktop with sshd (PoC M1).
var HimmelblauPackages = []string{"himmelblau", "pam-himmelblau", "nss-himmelblau", "himmelblau-qr-greeter", "himmelblau-sshd-config"}

// himmelblauUnits read pam_allow_groups only at start and are restarted after every configuration change.
var himmelblauUnits = []string{"himmelblaud.service", "himmelblaud-tasks.service"}

// himmelblauIDMapRange is the UID range Himmelblau derives directory UIDs from. sudo-rs 9-digit limit (sudo-rs 0.2.x
// refuses numeric users over 999999999 in Defaults and never matches them in rules); never change: changes directory
// UIDs of every device (plan M3b, answer to question 2).
const himmelblauIDMapRange = "200000-999999999"

// himmelblauCacheTimeout keeps Himmelblau's cached-user refresh from rotating the refresh token behind the Hello
// PIN: Himmelblau 4.0.x re-seals the token only at a PIN login and presents the sealed one at the next, so a
// background rotation deletes the Hello key (ADR 0019 amendment 2026-10-17). Equal to the provider's refresh
// token validity (server/internal/adapters/authentik/devicelogin.go): the refresh can then only run when the
// sealed token has expired anyway. Remove when the upstream fix is pinned.
const himmelblauCacheTimeout = 2592000

// himmelblauNoSudoGroup is Himmelblau's local_sudo_group, a group the agent never creates. Paddock alone owns sudo
// (ADR 0008): Himmelblau's local-group task removes every account from local_sudo_group unless it is in an Entra
// sudo group (sudo_groups, never rendered), and its periodic reconciliation did so every five minutes on the lab
// device. Removal from a missing group is a no-op (getent fails first); an addition never happens without
// sudo_groups (plan M8x decision 54).
const himmelblauNoSudoGroup = "paddock-no-sudo"

// LoginPendingRecord keeps what a change of himmelblau.conf still owes across passes and agent restarts: the restart
// of himmelblaud, which reads pam_allow_groups only at start, and a suspension that is not reported yet (plan M3b
// amendment 2026-12-09).
const LoginPendingRecord = "/var/lib/paddock/state/login-pending.json"

// loginPending is the content of the LoginPendingRecord. TerminatedSessions are the logind IDs of the sessions
// SessionsTerminated counts, at most maxTerminatedSessions: a session that logind still lists while it closes is
// terminated again on the next pass but counted once.
type loginPending struct {
	Restart            bool     `json:"restart"`
	Suspension         bool     `json:"suspension"`
	SessionsTerminated int      `json:"sessions_terminated"`
	TerminatedSessions []string `json:"terminated_sessions,omitempty"`
}

// maxTerminatedSessions bounds the session IDs a pending suspension keeps; sessions beyond it are still counted.
const maxTerminatedSessions = 1024

// restartWait bounds the wait for himmelblaud to become active after a restart.
const restartWait = 30 * time.Second

// Login reconciles the login resource (plan M3b decisions 6–10): the Himmelblau packages, himmelblau.conf, the deny
// list of locked users and the sessions of newly locked users or, when logins are suspended, of all directory
// users. It verifies the PAM configuration but never edits it. An outstanding himmelblaud restart and a suspension
// not reported yet are kept in the LoginPendingRecord, so that neither is lost when the agent restarts.
type Login struct {
	Sys    System
	Events *Events
	// lastFailure is the login.apply_failed reported last; the same failure is not reported again by every drift
	// pass.
	lastFailure string
	// failureReports is the count of login.* events right after lastFailure was reported.
	failureReports uint64
	pamBroken      bool
	// Now is the clock of the installation back-off (nil: time.Now). After a package installation timed out,
	// aptRetryAt is the earliest next attempt and aptTimeoutErr its error, reported meanwhile.
	Now           func() time.Time
	aptTimeouts   int
	aptRetryAt    time.Time
	aptTimeoutErr error
	// Shield is Paddock's own hold of himmelblaud around package transactions (PDK-983): a daemon it holds is not
	// stopped, and a restart waits for a hold to end. daemonStopped marks a stop reported as tamper.service_stopped
	// and not seen running since; restartPending a configuration change whose restart a hold deferred. Plan reads
	// both from the agent socket while the drift loop applies.
	Shield         *NSSShield
	daemonStopped  atomic.Bool
	restartPending atomic.Bool
	// reloadPending marks socket drop-ins written whose daemon-reload failed; the next pass retries it.
	reloadPending atomic.Bool
	// Actions records the agent's own restarts of himmelblaud and holds the shield's; nil: none are known. daemonRun
	// is himmelblaud's run on the last pass that saw it running, the reference of a stop/start cycle (PDK-1400);
	// runMu guards it, because Plan reads it from the agent socket.
	// Runs keeps daemonRun across agent restarts within a boot; nil: memory only.
	Actions   *UnitActions
	Runs      *UnitRuns
	runMu     sync.Mutex
	daemonRun unitRun
	// suspensionPending marks a suspension whose himmelblau.conf is written but not yet in effect in a restarted
	// himmelblaud, suspensionTerminated the distinct sessions terminated for it so far and suspensionSessions their
	// IDs; pendingLoaded that the LoginPendingRecord was read. Only Apply uses them.
	suspensionPending    bool
	suspensionTerminated int
	suspensionSessions   []string
	pendingLoaded        bool
	// Guard sees every write of the LoginManagedFiles; nil: they are not checked.
	Guard FileGuard
	// prev is the login spec of the last enforced bundle, prevApplied whether there was one: what Paddock wrote
	// before Guard saw its writes (SetPrevious).
	prev        *bundle.LoginSpec
	prevApplied bool
}

// SetPrevious tells Login the login resource of the bundle the agent enforced before this start (nil: none) and
// whether there was such a bundle. Apply and EnsureDenyList hand its renders to the Guard, so that a change made
// before the agent update is judged against what Paddock wrote, never against the disk.
func (l *Login) SetPrevious(r *bundle.Resource, applied bool) {
	l.prev, l.prevApplied = nil, applied
	if r == nil {
		return
	}
	if s, err := l.spec(*r); err == nil {
		l.prev = &s
	}
}

// Type implements Reconciler.
func (l *Login) Type() string { return bundle.TypeLogin }

func (l *Login) spec(r bundle.Resource) (bundle.LoginSpec, error) {
	var s bundle.LoginSpec
	if err := json.Unmarshal(r.Spec, &s); err != nil {
		return s, fmt.Errorf("invalid login spec: %w", err)
	}
	if s.Provider != bundle.ProviderHimmelblau {
		return s, fmt.Errorf("unsupported login provider %q", s.Provider)
	}
	if !bundle.ValidHimmelblauVersion(s.Himmelblau.PackageVersion) {
		return s, fmt.Errorf("invalid himmelblau package_version %q", s.Himmelblau.PackageVersion)
	}
	if s.SessionAction != bundle.SessionActionLockScreen && s.SessionAction != bundle.SessionActionTerminate {
		return s, fmt.Errorf("invalid session_action %q", s.SessionAction)
	}
	if !validNotice(s.Notice) {
		return s, errors.New("invalid notice: not plain text of at most 2000 characters")
	}
	// Defence in depth with the server's own rules (plan M12h decision 14): every value ends up in a line-based
	// file, and a refused spec never reaches himmelblau.conf.
	if err := policy.ValidateLoginSpec(s); err != nil {
		return s, fmt.Errorf("%w: %w", ErrInvalidSpec, err)
	}
	return s, nil
}

// plainValue is a non-empty value without whitespace, control characters, comment or list separators.
func plainValue(v string) bool {
	if v == "" {
		return false
	}
	for _, r := range v {
		if r <= ' ' || r == 0x7f || r == '#' || r == ';' || r == ',' {
			return false
		}
	}
	return true
}

// loginState is what Plan and Apply compare the device with: the local accounts and the desired files.
type loginState struct {
	local              map[string]int
	wantConf, wantDeny []byte
}

func (l *Login) state(s bundle.LoginSpec) (loginState, error) {
	var st loginState
	passwd, _, err := l.Sys.ReadFile("/etc/passwd")
	if err != nil {
		return st, fmt.Errorf("read /etc/passwd: %w", err)
	}
	st.local = sessions.LocalUIDs(passwd)
	st.wantConf = renderHimmelblauConf(s)
	st.wantDeny = renderDenyList(s, st.local)
	return st, nil
}

// Plan implements Reconciler.
func (l *Login) Plan(ctx context.Context, r bundle.Resource) ([]string, error) {
	s, err := l.spec(r)
	if err != nil {
		return nil, err
	}
	st, err := l.state(s)
	if err != nil {
		return nil, err
	}
	var changes []string
	if !l.installed(s.Himmelblau.PackageVersion) {
		changes = append(changes, "package")
	}
	if !l.fileIs(HimmelblauConf, st.wantConf) || !l.socketDropInsAre() || l.reloadPending.Load() {
		changes = append(changes, "config")
	}
	if !l.fileIs(DenyList, st.wantDeny) {
		changes = append(changes, "deny_list")
	}
	if file := l.pamProblem(); file != "" {
		changes = append(changes, "pam "+file)
	}
	for _, path := range l.noticeChanges(l.renderNotice(s.Notice)) {
		changes = append(changes, "notice "+path)
	}
	if l.Shield.Pending(ctx) {
		changes = append(changes, "finish himmelblaud hold")
	}
	if l.restartPending.Load() {
		changes = append(changes, "restart himmelblaud")
	}
	switch state, st := l.daemonState(ctx); {
	case (state == WatchInactive || state == WatchFailed) && !l.daemonStopped.Load():
		changes = append(changes, "report "+himmelblauUnits[0]+" "+state)
	case state == daemonRunning && l.daemonStopped.Load():
		changes = append(changes, "clear "+himmelblauUnits[0])
	case state == daemonRunning && !st.run.same(l.lastRun()):
		// Apply compares the run with the last one and keeps it.
		changes = append(changes, "observe "+himmelblauUnits[0]+" run")
	}
	return changes, nil
}

// daemonRunning is the daemonState of a running himmelblaud.
const daemonRunning = "running"

// daemonState is the state of himmelblaud as far as a foreign stop goes: daemonRunning, WatchInactive or WatchFailed;
// "" while the package is not installed, the unit is starting, stopping or restarting, systemd cannot be asked, or
// the agent's own shield holds it; st is what systemd answered.
func (l *Login) daemonState(ctx context.Context) (state string, st unitStatus) {
	if !l.Sys.PackageInstalled("himmelblau") || l.Shield.Holds(himmelblauUnits[0]) {
		return "", st
	}
	st, err := showUnit(ctx, l.Sys, himmelblauUnits[0])
	// A hold writes its marker before it stops the daemon: a stop seen here with a hold that began after the first
	// check is that hold's.
	switch {
	case l.Shield.Holds(himmelblauUnits[0]):
		return "", st
	case err != nil:
		return "", st
	case st.state == watchRunning:
		return daemonRunning, st
	case st.state == WatchInactive || st.state == WatchFailed:
		return st.state, st
	}
	return "", st
}

// lastRun is the reference run of himmelblaud: the one this process saw last or, before it saw one, the one kept for
// this boot, so that a cycle while the agent was restarting is not lost.
func (l *Login) lastRun() unitRun {
	l.runMu.Lock()
	defer l.runMu.Unlock()
	if !l.daemonRun.known() {
		return l.Runs.get(himmelblauUnits[0])
	}
	return l.daemonRun
}

func (l *Login) setRun(r unitRun) {
	l.runMu.Lock()
	defer l.runMu.Unlock()
	l.daemonRun = r
	l.Runs.set(himmelblauUnits[0], r)
}

// reportDaemon reports a foreign stop of himmelblaud once per stop as tamper.service_stopped (protected area 4). It
// never starts the daemon: a local administrator may stop it on purpose around an apt run of their own (PDK-983), and
// the agent does not act on its own initiative (agent design contract 8). A daemon that runs but was stopped and
// started since the last pass is reported once per cycle (PDK-1400), unless the agent's own restart, a hold of the
// shield or a package transaction it is attributable to explains it.
func (l *Login) reportDaemon(ctx context.Context) {
	switch state, st := l.daemonState(ctx); state {
	case WatchInactive, WatchFailed:
		l.setRun(unitRun{})
		if !l.daemonStopped.Swap(true) {
			slog.WarnContext(ctx, "himmelblaud stopped outside Paddock", "state", state)
			l.Events.emit(protocol.EventTamperServiceStopped, protocol.TamperServiceStopped{Unit: himmelblauUnits[0], State: state})
		}
	case daemonRunning:
		now := l.now()
		if !l.daemonStopped.Swap(false) {
			if c, reason := cycle(ctx, l.Sys, l.Actions, himmelblauUnits[0], l.lastRun(), st, now); c != "" {
				slog.WarnContext(ctx, "himmelblaud stopped and started again outside Paddock", "state", c, "reason", reason)
				l.Events.emit(protocol.EventTamperServiceStopped, protocol.TamperServiceStopped{Unit: himmelblauUnits[0],
					State: c, Reason: reason})
			}
		}
		st.run.seen = now
		l.setRun(st.run)
	}
}

// Apply implements Reconciler: package, deny list, configuration with daemon restart, sessions, PAM check. The deny
// list and the sessions do not depend on the package: neither a failed installation nor a failed configuration write
// before it delays a lock (PDK-1126e). Neither does a suspension or its lifting while an installed Himmelblau fails to
// upgrade (PDK-1126f): the configuration that changes it is applied anyway. A suspension terminates the directory
// sessions on every pass until himmelblaud restarted with it and is reported once, after that restart (plan M3b
// amendment 2026-12-09).
func (l *Login) Apply(ctx context.Context, r bundle.Resource) Result {
	s, err := l.spec(r)
	if err != nil {
		return errorResult(r.ID, err)
	}
	l.Shield.Recover(ctx)
	st, err := l.state(s)
	if err != nil {
		return errorResult(r.ID, err)
	}
	// Only Apply hands the renders over: a report-only device runs Plan alone and never writes them. The socket
	// drop-ins have no previous render: agents before them never wrote them (plan M5a amendment 2026-11-17 f).
	// A previous configuration whose packages are not installed may have been taken back by a failed installation.
	if l.Guard != nil && l.prev != nil {
		if l.installed(l.prev.Himmelblau.PackageVersion) {
			l.Guard.Expect(HimmelblauConf, renderHimmelblauConf(*l.prev))
		}
		l.Guard.Expect(DenyList, renderDenyList(*l.prev, st.local))
	}
	l.confirmManaged(st, true)
	if !l.pendingLoaded {
		l.pendingLoaded = true
		l.loadPending(ctx)
	}
	var changed []string
	var aptErr error
	wasSuspended := suspendedConf(l.read(HimmelblauConf))
	// The suspension intent goes first, before either writer of the suspended configuration (installPackages before a
	// package installation, then Apply): a process that dies after that write leaves a successor that finds the
	// configuration suspended already and would otherwise neither terminate nor report.
	suspensionIntent := s.Suspended && !wasSuspended && suspendedConf(st.wantConf)
	intentWritten := suspensionIntent
	if suspensionIntent {
		l.writeRecord(ctx, loginPending{Restart: true, Suspension: true})
	}
	// A suspension and its lifting must not wait for an upgrade that may fail for hours (apt back-off): the packages
	// already installed read pam_allow_groups too. Without them there is no directory login to suspend, and the
	// configuration still never stays without the package (plan M4b.1 step 6).
	suspensionChanges := suspendedConf(st.wantConf) != wasSuspended && l.packagesPresent()
	confWritten := false
	if !l.installed(s.Himmelblau.PackageVersion) {
		var installed bool
		installed, confWritten, aptErr = l.installPackages(ctx, s.Himmelblau.PackageVersion, st.wantConf, suspensionChanges)
		if installed {
			changed = append(changed, "package")
		}
	}
	wasDenied := denied(l.read(DenyList))
	if !l.fileIs(DenyList, st.wantDeny) {
		if err := l.writeManaged(DenyList, st.wantDeny); err != nil {
			// installPackages may have written a suspension or its lifting already: memory and record must carry it to
			// the next pass of this process (plan M3b amendment 2026-12-09 b, rule 13).
			flipped := suspendedConf(l.read(HimmelblauConf)) != wasSuspended
			if flipped {
				l.restartPending.Store(true)
			}
			if !l.settleSuspension(ctx, s, wasSuspended, intentWritten, false) && flipped {
				l.persistPending(ctx)
			}
			return l.fail(r.ID, protocol.LoginStageDenyList, err)
		}
		changed = append(changed, "deny_list")
	}
	// With the deny list written, a failure from here on is reported after the sessions: the next pass sees the user
	// as denied already and would never run the session action of the lock (PDK-1126d).
	var confErr error
	confStage := protocol.LoginStageConfig
	applyConf := aptErr == nil || suspensionChanges
	confApplied := false
	if applyConf && (confWritten || !l.fileIs(HimmelblauConf, st.wantConf)) {
		// The intent goes first: a process that dies between this write and the restart must still owe the restart.
		if !suspensionIntent {
			l.writePending(ctx, true)
			intentWritten = true
		}
		if confErr = l.writeManaged(HimmelblauConf, st.wantConf); confErr == nil {
			changed = append(changed, "config")
			l.restartPending.Store(true)
			confApplied = true
		}
	}
	if aptErr == nil && confErr == nil {
		written, err := l.ensureSocketDropIn(ctx)
		if written && !slices.Contains(changed, "config") {
			changed = append(changed, "config")
		}
		confErr = err
	}
	l.settleSuspension(ctx, s, wasSuspended, intentWritten, confApplied)
	// A restart that failed after the suspension's configuration was written must be retried while the upgrade still
	// fails: himmelblaud reads pam_allow_groups only at start, and the suspension no longer changes on later passes.
	if (applyConf || l.packagesPresent()) && confErr == nil && l.restartPending.Load() {
		confErr, confStage = l.restartAfterHolds(ctx), protocol.LoginStageRestart
		if !l.restartPending.Load() {
			l.persistPending(ctx)
		}
	}
	noticeChanged, noticeErr := l.applyNotice(ctx, s.Notice)
	if noticeChanged && noticeErr == nil {
		changed = append(changed, "notice")
	}
	if len(changed) > 0 {
		l.Events.emit(protocol.EventLoginApplied, protocol.LoginApplied{Changed: changed})
	}
	// Sessions end only once the suspension the server ordered is written to himmelblau.conf: before that the device
	// does not carry it yet, and the pass that writes it starts the terminations.
	pending := l.suspensionPending
	err = l.sessions(ctx, s, st.local, wasDenied, pending && suspendedConf(l.read(HimmelblauConf)))
	if pending {
		l.persistPending(ctx)
	}
	if err != nil {
		return l.fail(r.ID, protocol.LoginStageSessions, err)
	}
	// While the suspension waits for the restart, the admin must see why it is not reported, also behind a failing
	// upgrade.
	if l.suspensionPending && confErr != nil {
		return l.fail(r.ID, confStage, confErr)
	}
	if aptErr != nil {
		stage := protocol.LoginStageApt
		if errors.Is(aptErr, errConfig) {
			stage = protocol.LoginStageConfig
		}
		return l.fail(r.ID, stage, aptErr)
	}
	if res, ok := l.checkPAM(r.ID); !ok {
		return res
	}
	if confErr != nil {
		return l.fail(r.ID, confStage, confErr)
	}
	if noticeErr != nil {
		return l.fail(r.ID, protocol.LoginStageNotice, noticeErr)
	}
	l.lastFailure = ""
	l.prev = &s
	l.reportDaemon(ctx)
	if len(changed) == 0 {
		return Result{ID: r.ID, Status: OK}
	}
	return Result{ID: r.ID, Status: Changed}
}

// settleSuspension sets or clears the pending suspension from the configuration on disk, or takes back an intent that
// owes nothing, and reports whether it persisted the record. Rules 5 and 13 of plan M3b amendment 2026-12-09 share it,
// so that the normal path and an early return cannot diverge.
func (l *Login) settleSuspension(ctx context.Context, s bundle.LoginSpec, wasSuspended, intentWritten, confApplied bool) bool {
	switch {
	case !s.Suspended && l.suspensionPending:
		l.suspensionPending, l.suspensionTerminated, l.suspensionSessions = false, 0, nil
	case s.Suspended && !wasSuspended && suspendedConf(l.read(HimmelblauConf)):
		l.suspensionPending, l.suspensionTerminated, l.suspensionSessions = true, 0, nil
		l.restartPending.Store(true)
	case intentWritten && !confApplied:
		// The configuration write failed or a failed first installation took the configuration back: the intent
		// owes nothing.
	default:
		return false
	}
	l.persistPending(ctx)
	return true
}

// failureCause is the stable part of an error: the errno when there is one, else the text. A file write puts a random
// temporary name into its message, so on a read-only or full disk the text differs on every pass.
func failureCause(err error) string {
	if errno := syscall.Errno(0); errors.As(err, &errno) {
		return errno.Error()
	}
	return err.Error()
}

// fail reports login.apply_failed once per distinct failure and returns the error result. A package operation
// killed at its timeout has reason timeout. A lasting failure of any stage is reported again once another login.* event
// replaced it on the server.
func (l *Login) fail(id, stage string, err error) Result {
	key := stage + ": " + failureCause(err)
	// The attention page reads only the newest login.* event of a device; a lasting failure must see it for as long
	// as it lasts, not only until another login.* event (for example login.nss_shield) replaces it.
	replaced := l.Events.loginCount() != l.failureReports
	if key != l.lastFailure || replaced {
		l.lastFailure = key
		ev := protocol.LoginApplyFailed{Stage: stage, Message: err.Error()}
		if errors.Is(err, context.DeadlineExceeded) {
			ev.Reason = protocol.LoginFailureTimeout
		}
		l.Events.emit(protocol.EventLoginApplyFailed, ev)
		l.failureReports = l.Events.loginCount()
	}
	return errorResult(id, fmt.Errorf("%s: %w", stage, err))
}

// checkPAM verifies the deny-list PAM lines; a deviation is reported once as login.apply_failed (stage pam) and
// tamper.protected_file_changed until the package reconfiguration restored them.
func (l *Login) checkPAM(id string) (Result, bool) {
	file := l.pamProblem()
	if file == "" {
		l.pamBroken = false
		return Result{}, true
	}
	if !l.pamBroken {
		l.pamBroken = true
		l.Events.emit(protocol.EventTamperProtectedFileChanged, protocol.TamperProtectedFileChanged{File: file})
	}
	return l.fail(id, protocol.LoginStagePAM, fmt.Errorf("the paddock-deny PAM profile is not in effect in %s; run dpkg-reconfigure paddock-agent", file)), false
}

// DenyListID is the plan and report ID of the deny list on a device without a login resource (plan M4a step 0c).
const DenyListID = "login:deny_list"

// DenyListManaged reports whether the deny-list PAM profile is enabled (either of its lines is present), so that the
// agent keeps /etc/paddock/login-deny in place.
func (l *Login) DenyListManaged() bool {
	return slices.Contains(pamLines(l.read(commonAuth)), DenyAuthLine) || slices.Contains(pamLines(l.read(commonAccount)), DenyAccountLine)
}

// DenyListMissing reports whether the deny list is managed while /etc/paddock/login-deny does not exist.
func (l *Login) DenyListMissing() bool {
	if !l.DenyListManaged() {
		return false
	}
	_, _, err := l.Sys.ReadFile(DenyList)
	return errors.Is(err, fs.ErrNotExist)
}

// EnsureDenyList writes an empty deny list if DenyListMissing; it is used on devices without a login resource, where
// pam_listfile would otherwise log at every authentication (plan M4a step 0c). An existing list stays as it is:
// without a login resource the agent does not know who is locked.
func (l *Login) EnsureDenyList() (bool, error) {
	if !l.DenyListMissing() {
		return false, nil
	}
	// The agent before this start kept the list in place, so its absence after an enforced bundle is a change: it
	// unlocks every locked user (plan M5a amendment 2026-11-17 f).
	if l.Guard != nil && l.prevApplied {
		l.Guard.Expect(DenyList, []byte{})
	}
	if err := l.writeManaged(DenyList, []byte{}); err != nil {
		return false, fmt.Errorf("write %s: %w", DenyList, err)
	}
	return true, nil
}

// pamProblem returns the PAM file that lacks its deny line ("" if both are in place): common-account must contain
// DenyAccountLine, common-auth DenyAuthLine before any pam_himmelblau line.
func (l *Login) pamProblem() string {
	auth := pamLines(l.read(commonAuth))
	deny := slices.Index(auth, DenyAuthLine)
	himmelblau := slices.IndexFunc(auth, func(line string) bool { return strings.Contains(line, "pam_himmelblau.so") })
	if deny < 0 || (himmelblau >= 0 && himmelblau < deny) {
		return commonAuth
	}
	if !slices.Contains(pamLines(l.read(commonAccount)), DenyAccountLine) {
		return commonAccount
	}
	return ""
}

// pamLines returns the non-comment lines of a PAM file with single spaces between fields.
func pamLines(data []byte) []string {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		if f := strings.Fields(sc.Text()); len(f) > 0 && !strings.HasPrefix(f[0], "#") {
			out = append(out, strings.Join(f, " "))
		}
	}
	return out
}

// errConfig marks a failure to write the configuration before the installation (stage config).
var errConfig = errors.New("write the configuration")

// aptBackoffMax bounds the wait after package installations that timed out; the first wait is PackageTimeout and
// every further timeout doubles it.
const aptBackoffMax = 4 * time.Hour

// installPackages writes the configuration and installs the packages. The configuration comes first: the packages
// start himmelblaud, and himmelblau-sshd-config restarts sshd, which himmelblaud orders after itself
// (Before=sshd.service). Without its configuration himmelblaud fails in a restart loop, sshd's start waits behind it,
// and the installation waits for sshd: SSH stays down and the installation never ends (plan M4b.1 step 6). No
// Himmelblau package ships the file, so dpkg leaves it alone. A failed installation takes it back, so there is no
// configuration without the package — except after a timeout, which may leave the packages half configured and their
// maintainer scripts in need of it, and a configuration that keepConf keeps for the packages already installed. After a
// timeout the installation waits for a back-off before it is tried again.
func (l *Login) installPackages(ctx context.Context, version string, conf []byte, keepConf bool) (installed, confWritten bool, err error) {
	now := l.now()
	if now.Before(l.aptRetryAt) {
		return false, false, l.aptTimeoutErr
	}
	previous, _, readErr := l.Sys.ReadFile(HimmelblauConf)
	if !l.fileIs(HimmelblauConf, conf) {
		if l.Guard != nil {
			l.Guard.BeforeWrite(HimmelblauConf)
		}
		if err := l.Sys.WriteFileAtomic(HimmelblauConf, conf, 0o644, 0, 0); err != nil {
			return false, false, fmt.Errorf("%w: %w", errConfig, err)
		}
		confWritten = true
	}
	if _, err := l.ensureSocketDropIn(ctx); err != nil {
		// Not errConfig: that skips the installation. The drift step after the installation retries it.
		slog.WarnContext(ctx, "writing the himmelblaud socket drop-ins before the installation failed", "error", err)
	}
	err = l.install(ctx, version)
	// The guard records the configuration only once it stays: a failed installation takes it back, a timeout or keepConf
	// keeps it (plan M5a amendment 2026-11-17 f).
	if confWritten && l.Guard != nil && (err == nil || keepConf || errors.Is(err, context.DeadlineExceeded)) {
		l.Guard.Written(HimmelblauConf, conf)
	}
	switch {
	case err == nil:
		l.aptTimeouts, l.aptRetryAt, l.aptTimeoutErr = 0, time.Time{}, nil
		return true, confWritten, nil
	case errors.Is(err, context.DeadlineExceeded):
		backoff := aptBackoffMax
		if l.aptTimeouts < 4 {
			backoff = min(PackageTimeout<<l.aptTimeouts, aptBackoffMax)
		}
		l.aptTimeouts++
		l.aptRetryAt = now.Add(backoff)
		l.aptTimeoutErr = fmt.Errorf("killed after %s, next attempt in %s: %w", PackageTimeout, backoff, err)
		return false, confWritten, l.aptTimeoutErr
	case keepConf:
		return false, confWritten, err
	case confWritten && readErr == nil:
		return false, confWritten, errors.Join(err, l.Sys.WriteFileAtomic(HimmelblauConf, previous, 0o644, 0, 0))
	case confWritten:
		return false, confWritten, errors.Join(err, l.Sys.Remove(HimmelblauConf))
	}
	return false, confWritten, err
}

// ensureSocketDropIn writes the HimmelblauSocketDropIns that differ and reloads systemd, so that the next stop of the
// socket units removes their nodes. It goes with the configuration, before the packages start the units; a failed
// installation leaves it, inert without the unit.
func (l *Login) ensureSocketDropIn(ctx context.Context) (bool, error) {
	written := false
	for _, p := range HimmelblauSocketDropIns {
		if l.fileIs(p, himmelblaudSocketDropIn) {
			continue
		}
		if err := l.writeManaged(p, himmelblaudSocketDropIn); err != nil {
			return written, err
		}
		written = true
	}
	if !written && !l.reloadPending.Load() {
		return false, nil
	}
	l.reloadPending.Store(true)
	if err := run(ctx, l.Sys, []string{"systemctl daemon-reload"}); err != nil {
		return written, err
	}
	l.reloadPending.Store(false)
	return true, nil
}

// writeManaged writes one of the LoginManagedFiles 0644 root:root between the guard's check and its record.
func (l *Login) writeManaged(path string, data []byte) error {
	if data == nil {
		data = []byte{} // the guard takes nil for a removal
	}
	if l.Guard != nil {
		l.Guard.BeforeWrite(path)
	}
	err := l.Sys.WriteFileAtomic(path, data, 0o644, 0, 0)
	if err == nil && l.Guard != nil {
		l.Guard.Written(path, data)
	}
	return err
}

// confirmManaged records the LoginManagedFiles that hold Paddock's render as their baseline: Paddock's own content,
// never the disk's, so that an entry a crash, an unsaved record or an older agent left behind follows the file
// (plan M5a amendment 2026-11-17 f). withConf false leaves himmelblau.conf out.
func (l *Login) confirmManaged(st loginState, withConf bool) {
	if l.Guard == nil {
		return
	}
	files := map[string][]byte{DenyList: st.wantDeny}
	if withConf {
		files[HimmelblauConf] = st.wantConf
	}
	for _, p := range HimmelblauSocketDropIns {
		files[p] = himmelblaudSocketDropIn
	}
	for p, render := range files {
		if l.fileIs(p, render) {
			l.Guard.Written(p, render)
		}
	}
}

// ConfirmPrevious confirms at agent start, before the first integrity pass, the files that hold the renders of the
// previously enforced spec: an older agent may have written them since the baseline last moved (plan M5a amendment
// 2026-11-17 f).
func (l *Login) ConfirmPrevious() {
	if l.Guard == nil || l.prev == nil {
		return
	}
	if st, err := l.state(*l.prev); err == nil {
		l.confirmManaged(st, l.installed(l.prev.Himmelblau.PackageVersion))
	}
}

func (l *Login) socketDropInsAre() bool {
	return !slices.ContainsFunc(HimmelblauSocketDropIns, func(p string) bool { return !l.fileIs(p, himmelblaudSocketDropIn) })
}

func (l *Login) now() time.Time {
	if l.Now != nil {
		return l.Now()
	}
	return time.Now()
}

// installed reports whether every Himmelblau package is installed in version (Debian versions "<version>-…").
func (l *Login) installed(version string) bool {
	for _, p := range HimmelblauPackages {
		if v := l.Sys.PackageVersion(p); v != version && !strings.HasPrefix(v, version+"-") {
			return false
		}
	}
	return true
}

// packagesPresent reports whether every Himmelblau package is installed, in any version.
func (l *Login) packagesPresent() bool {
	return !slices.ContainsFunc(HimmelblauPackages, func(p string) bool { return l.Sys.PackageVersion(p) == "" })
}

// install adds the official repository of version with the embedded key, updates only that source and installs the
// packages non-interactively with the dpkg options of the upstream installer (PoC M1). apt waits up to 10 minutes
// for a dpkg lock held by e.g. unattended-upgrades (plan M3b risk R1). If the installation fails on a dependency, the
// device's other package lists may be stale: install updates every source once and tries again (plan M3.1
// decision 4).
func (l *Login) install(ctx context.Context, version string) error {
	versionID, err := l.ubuntuVersion()
	if err != nil {
		return err
	}
	source := fmt.Sprintf("deb [signed-by=%s] https://packages.himmelblau-idm.org/stable/%s/deb/ubuntu%s/ ./\n", himmelblauKeyring, version, versionID)
	if err := l.Sys.WriteFileAtomic(himmelblauKeyring, himmelblauKey, 0o644, 0, 0); err != nil {
		return err
	}
	if err := l.Sys.WriteFileAtomic(himmelblauSource, []byte(source), 0o644, 0, 0); err != nil {
		return err
	}
	if _, err := l.apt(ctx, "update", "-q", "-o", "Dir::Etc::sourcelist=sources.list.d/paddock-himmelblau.list",
		"-o", "Dir::Etc::sourceparts=-", "-o", "APT::Get::List-Cleanup=0", "-o", "DPkg::Lock::Timeout=600"); err != nil {
		return err
	}
	args := append([]string{"install", "-y", "-q", "-o", "DPkg::Lock::Timeout=600", "-o", "Dpkg::Options::=--force-confdef",
		"-o", "Dpkg::Options::=--force-confold"}, HimmelblauPackages...)
	out, err := l.apt(ctx, args...)
	if err != nil && strings.Contains(out, "dpkg was interrupted") {
		// An installation killed at its timeout: dpkg finishes it first.
		if _, err = l.packageRun(ctx, "dpkg", l.Sys.Dpkg, "--configure", "-a"); err == nil {
			out, err = l.apt(ctx, args...)
		}
	}
	if err != nil && dependencyFailure(out) {
		if _, err = l.apt(ctx, "update", "-q", "-o", "DPkg::Lock::Timeout=600"); err == nil {
			_, err = l.apt(ctx, args...)
		}
	}
	if err != nil {
		return err
	}
	if !l.installed(version) {
		return fmt.Errorf("himmelblau %s is not installed after apt-get install (installed: %q)", version, l.Sys.PackageVersion("himmelblau"))
	}
	return nil
}

// apt runs apt-get and returns its output; a non-zero exit is an error with the last output line.
func (l *Login) apt(ctx context.Context, args ...string) (string, error) {
	return l.packageRun(ctx, "apt-get", l.Sys.AptGet, args...)
}

// packageRun runs a package tool (System.AptGet or System.Dpkg); a non-zero exit is an error with the last output
// line, a timeout an error wrapping context.DeadlineExceeded.
func (l *Login) packageRun(ctx context.Context, name string, tool func(context.Context, ...string) (string, int, error), args ...string) (string, error) {
	out, exit, err := tool(ctx, args...)
	if err != nil {
		return out, fmt.Errorf("%s %s: %w", name, args[0], err)
	}
	if exit != 0 {
		return out, fmt.Errorf("%s %s: exit %d: %s", name, args[0], exit, lastLine(out))
	}
	return out, nil
}

// aptDependencyErrors are apt-get install messages that stale package lists cause: a dependency the lists name in a
// version the mirror no longer has (404, then "Unable to fetch some archives"), or a dependency they do not know in
// the version a Himmelblau package needs.
var aptDependencyErrors = []string{"Unable to fetch some archives", "unmet dependencies", "has no installation candidate"}

func dependencyFailure(out string) bool {
	return slices.ContainsFunc(aptDependencyErrors, func(m string) bool { return strings.Contains(out, m) })
}

// ubuntuVersion returns VERSION_ID of an Ubuntu system; the repository has one tree per release. /etc/os-release is
// usually a symlink to /usr/lib/os-release, which os-release(5) names as the fallback.
func (l *Login) ubuntuVersion() (string, error) {
	vars, err := ReadOSRelease(l.Sys)
	if err != nil {
		return "", err
	}
	if vars["ID"] != "ubuntu" || !plainValue(vars["VERSION_ID"]) {
		return "", fmt.Errorf("unsupported distribution %q %q", vars["ID"], vars["VERSION_ID"])
	}
	return vars["VERSION_ID"], nil
}

// restartAfterHolds restarts the Himmelblau daemons when no hold of the shield runs, so that a restart neither starts
// the daemon in the middle of a hold nor fails because a hold stopped it. A hold that lasts past the shield's
// LockWait defers the restart to a later pass (restartPending); the configuration file is already in place.
func (l *Login) restartAfterHolds(ctx context.Context) error {
	ran, err := l.Shield.Exclusive(ctx, func() error { return l.restart(ctx) })
	switch {
	case err != nil:
		return err
	case !ran:
		slog.InfoContext(ctx, "himmelblaud restart deferred: a package transaction holds it")
		return nil
	}
	l.restartPending.Store(false)
	return nil
}

// restart restarts the Himmelblau daemons, which read pam_allow_groups only at start, and waits until himmelblaud
// is active. reset-failed first: the package starts the daemon before a configuration exists, which hits the
// start limit (PoC M1).
func (l *Login) restart(ctx context.Context) error {
	from := l.now()
	defer func() { l.Actions.Record(himmelblauUnits, from, l.now()) }()
	for _, verb := range []string{"reset-failed", "restart"} {
		for _, u := range himmelblauUnits {
			if err := run(ctx, l.Sys, []string{"systemctl " + verb + " " + u}); err != nil {
				return err
			}
		}
	}
	deadline := time.Now().Add(restartWait)
	for {
		out, _, err := l.Sys.Systemctl(ctx, "is-active", himmelblauUnits[0])
		if err != nil {
			return err
		}
		if firstLine(out) == "active" {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s is %s %s after the restart", himmelblauUnits[0], firstLine(out), restartWait)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

// sessions locks or terminates the sessions of newly locked users (not in wasDenied) and, when suspended, terminates
// the sessions of all directory users (plan M3b decision 10) and counts those not counted before. Once himmelblaud
// restarted with the suspension (no restart pending), it reports logins.suspension_applied with the total and ends
// the pending suspension. A failed session listing terminates and reports nothing: the suspension stays pending.
func (l *Login) sessions(ctx context.Context, s bundle.LoginSpec, local map[string]int, wasDenied map[string]bool, suspended bool) error {
	var locked []string
	for _, u := range s.LockedUsers {
		if !wasDenied[u] && !slices.Contains(s.BreakGlassAccounts, u) {
			locked = append(locked, u)
		}
	}
	if len(locked) == 0 && !suspended {
		return nil
	}
	list, err := sessions.List(ctx, l.Sys.Loginctl)
	if err != nil {
		return err
	}
	var errs []error
	for _, u := range locked {
		short, _, _ := strings.Cut(u, "@")
		var own []sessions.Session
		for _, ss := range list {
			if (ss.User == u || ss.User == short) && sessions.IsDirectoryUser(ss, local, s.BreakGlassAccounts) {
				own = append(own, ss)
			}
		}
		ev := protocol.UserLockApplied{Username: u}
		if s.SessionAction == bundle.SessionActionTerminate {
			ended, err := l.terminate(ctx, own)
			ev.SessionsTerminated, errs = len(ended), append(errs, err)
		} else {
			for _, ss := range own {
				err := l.loginctl(ctx, "lock-session", ss.ID)
				if err == nil {
					ev.SessionsLocked++
				}
				errs = append(errs, err)
			}
		}
		l.Events.emit(protocol.EventUserLockApplied, ev)
	}
	if suspended {
		var dir []sessions.Session
		for _, ss := range list {
			if sessions.IsDirectoryUser(ss, local, s.BreakGlassAccounts) {
				dir = append(dir, ss)
			}
		}
		ended, err := l.terminate(ctx, dir)
		errs = append(errs, err)
		for _, ss := range ended {
			if slices.Contains(l.suspensionSessions, ss.ID) {
				continue
			}
			l.suspensionTerminated++
			if len(l.suspensionSessions) < maxTerminatedSessions {
				l.suspensionSessions = append(l.suspensionSessions, ss.ID)
			}
		}
		if !l.restartPending.Load() {
			l.Events.emit(protocol.EventLoginsSuspensionApplied, protocol.LoginsSuspensionApplied{SessionsTerminated: l.suspensionTerminated})
			l.suspensionPending, l.suspensionTerminated, l.suspensionSessions = false, 0, nil
		}
	}
	return errors.Join(errs...)
}

// loadPending takes over the LoginPendingRecord a previous agent process left. A record that cannot be read or
// decoded costs one restart of himmelblaud, which is harmless; a forgotten one may leave an old allow list in effect.
func (l *Login) loadPending(ctx context.Context) {
	data, _, err := l.Sys.ReadFile(LoginPendingRecord)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	var p loginPending
	if err == nil {
		err = json.Unmarshal(data, &p)
	}
	if err != nil {
		slog.WarnContext(ctx, "login pending record unreadable, restarting himmelblaud", "path", LoginPendingRecord, "err", err)
		l.restartPending.Store(true)
		return
	}
	if p.Restart {
		l.restartPending.Store(true)
	}
	l.suspensionPending, l.suspensionTerminated = p.Suspension, p.SessionsTerminated
	l.suspensionSessions = p.TerminatedSessions[:min(len(p.TerminatedSessions), maxTerminatedSessions)]
}

// persistPending writes the LoginPendingRecord while a restart or a suspension is pending and removes it otherwise.
func (l *Login) persistPending(ctx context.Context) {
	if l.restartPending.Load() || l.suspensionPending {
		l.writePending(ctx, l.restartPending.Load())
		return
	}
	if err := l.Sys.Remove(LoginPendingRecord); err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.WarnContext(ctx, "login pending record not removed", "path", LoginPendingRecord, "err", err)
	}
}

// writePending writes the LoginPendingRecord with the given restart and the pending suspension.
func (l *Login) writePending(ctx context.Context, restart bool) {
	l.writeRecord(ctx, loginPending{Restart: restart, Suspension: l.suspensionPending, SessionsTerminated: l.suspensionTerminated,
		TerminatedSessions: l.suspensionSessions})
}

// writeRecord writes p to the LoginPendingRecord. A failure only costs the pending state across an agent restart: the
// running process keeps it in memory, so the pass goes on.
func (l *Login) writeRecord(ctx context.Context, p loginPending) {
	data, err := json.Marshal(p)
	if err == nil {
		err = l.Sys.WriteFileAtomic(LoginPendingRecord, data, 0o600, 0, 0)
	}
	if err != nil {
		slog.WarnContext(ctx, "login pending record not written", "path", LoginPendingRecord, "err", err)
	}
}

// terminate ends the sessions' users (`loginctl terminate-user`, once per UID) and returns the sessions ended.
func (l *Login) terminate(ctx context.Context, list []sessions.Session) ([]sessions.Session, error) {
	var errs []error
	done := map[int]bool{}
	var ended []sessions.Session
	for _, ss := range list {
		if !done[ss.UID] {
			done[ss.UID] = true
			if err := l.loginctl(ctx, "terminate-user", strconv.Itoa(ss.UID)); err != nil {
				errs = append(errs, err)
				continue
			}
		}
		ended = append(ended, ss)
	}
	return ended, errors.Join(errs...)
}

func (l *Login) loginctl(ctx context.Context, args ...string) error {
	out, exit, err := l.Sys.Loginctl(ctx, args...)
	if err != nil {
		return err
	}
	if exit != 0 {
		return fmt.Errorf("loginctl %s: exit %d: %s", strings.Join(args, " "), exit, lastLine(out))
	}
	return nil
}

// read returns the content of a regular file, nil if it is missing or not a regular file.
func (l *Login) read(path string) []byte {
	data, _, err := l.Sys.ReadFile(path)
	if err != nil {
		return nil
	}
	return data
}

// fileIs reports whether path is a regular file 0644 root:root with content want; want nil means absent.
func (l *Login) fileIs(path string, want []byte) bool { return fileIs(l.Sys, path, want) }

// fileIs reports whether path holds exactly want (nil: absent) as a root-owned 0644 regular file.
func fileIs(sys System, path string, want []byte) bool {
	data, info, err := sys.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return want == nil
	}
	if err != nil || data == nil || want == nil || !bytes.Equal(data, want) || info.Mode().Perm() != 0o644 {
		return false
	}
	uid, gid := sys.Owner(info)
	return uid == 0 && gid == 0
}

// renderHimmelblauConf renders himmelblau.conf as in PoC M1 (plan M3b decision 7) plus the fixed local sudo group,
// the disabled local-group reconciliation, idmap_range and cache_timeout. sudo_groups is never rendered.
// pam_allow_groups is always written: empty denies everyone (suspension), a missing line would allow everyone.
func renderHimmelblauConf(s bundle.LoginSpec) []byte {
	h := s.Himmelblau
	var b bytes.Buffer
	b.WriteString("# Managed by Paddock. Do not edit: local changes are reverted.\n[global]\n")
	fmt.Fprintf(&b, "oidc_issuer_url = %s\napp_id = %s\ndomain = %s\n", h.OIDCIssuerURL, h.AppID, h.Domain)
	b.WriteString(strings.TrimSpace("pam_allow_groups = "+strings.Join(h.PamAllowGroups, ",")) + "\n")
	fmt.Fprintf(&b, "allow_console_password_only = false\nenable_hello = %t\nhello_pin_min_length = %d\nlocal_groups = users\n",
		h.EnableHello, h.HelloPinMinLength)
	fmt.Fprintf(&b, "local_sudo_group = %s\nlocal_groups_reconcile_interval = 0\n", himmelblauNoSudoGroup)
	fmt.Fprintf(&b, "idmap_range = %s\n", himmelblauIDMapRange)
	fmt.Fprintf(&b, "cache_timeout = %d\n", himmelblauCacheTimeout)
	return b.Bytes()
}

// suspendedConf reports whether a himmelblau.conf denies everyone (pam_allow_groups present and empty).
func suspendedConf(conf []byte) bool {
	for _, line := range strings.Split(string(conf), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok && strings.TrimSpace(k) == "pam_allow_groups" {
			return strings.TrimSpace(v) == ""
		}
	}
	return false
}

// renderDenyList returns the deny list (plan M3b decision 8): for every locked user that is no break-glass account
// the UPN and the short name, except a short name that is a local account below the directory UIDs. Without locked
// users it is empty, never absent: pam_listfile logs every authentication without the file (plan M3.1 decision 3).
func renderDenyList(s bundle.LoginSpec, local map[string]int) []byte {
	var names []string
	add := func(n string) {
		if !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	for _, u := range s.LockedUsers {
		if slices.Contains(s.BreakGlassAccounts, u) {
			continue
		}
		add(u)
		if short, _, ok := strings.Cut(u, "@"); ok && short != "" {
			if uid, isLocal := local[short]; !isLocal || uid >= sessions.FirstDirectoryUID {
				add(short)
			}
		}
	}
	if len(names) == 0 {
		return []byte{}
	}
	return []byte(strings.Join(names, "\n") + "\n")
}

// denied parses a deny list into a set of names.
func denied(data []byte) map[string]bool {
	out := map[string]bool{}
	for _, n := range strings.Fields(string(data)) {
		out[n] = true
	}
	return out
}

func lastLine(out string) string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}
