// Package agent is the run loop of `paddockd run` (plan M2b decisions 8, 9, 11–13): periodic and event-triggered
// check-ins with back-off, bundle apply, drift correction and the event spool. It never locks, wipes or blocks logins;
// it restarts the device only under an organization's enforce policy, for a restart the operating system asked for
// (ADR 0058 decision 6, package reboot). Without a server it keeps the last applied bundle and keeps spooling.
package agent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/phischl/paddock-mdm/agent/internal/apply"
	"github.com/phischl/paddock-mdm/agent/internal/buildinfo"
	"github.com/phischl/paddock-mdm/agent/internal/client"
	"github.com/phischl/paddock-mdm/agent/internal/commands"
	"github.com/phischl/paddock-mdm/agent/internal/config"
	"github.com/phischl/paddock-mdm/agent/internal/encrypt"
	"github.com/phischl/paddock-mdm/agent/internal/enroll"
	"github.com/phischl/paddock-mdm/agent/internal/fsutil"
	"github.com/phischl/paddock-mdm/agent/internal/health"
	"github.com/phischl/paddock-mdm/agent/internal/identity"
	"github.com/phischl/paddock-mdm/agent/internal/integrity"
	"github.com/phischl/paddock-mdm/agent/internal/localadmin"
	"github.com/phischl/paddock-mdm/agent/internal/luks"
	"github.com/phischl/paddock-mdm/agent/internal/paths"
	"github.com/phischl/paddock-mdm/agent/internal/reboot"
	"github.com/phischl/paddock-mdm/agent/internal/reconcile"
	"github.com/phischl/paddock-mdm/agent/internal/selfservice"
	"github.com/phischl/paddock-mdm/agent/internal/sessions"
	"github.com/phischl/paddock-mdm/agent/internal/spool"
	"github.com/phischl/paddock-mdm/agent/internal/state"
	"github.com/phischl/paddock-mdm/agent/internal/update"
	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/pkg/command"
	"github.com/phischl/paddock-mdm/pkg/protocol"
)

// Deps are the dependencies of the run loop.
type Deps struct {
	Layout  paths.Layout
	Config  config.Agent
	Trust   bundle.Trust
	Key     identity.Key
	Client  *client.Client
	Health  *health.State
	Applier *apply.Applier
	// Inventory is the fleetd reconciler of Applier; New lets the update policy gate its upgrades (plan M8d decision 23).
	Inventory *reconcile.Inventory
	// Software is the software reconciler of Applier; New gives it the server's reachability, and its status goes
	// into the health report after every pass (plan M13a decisions 25 and 27). Nil: no software report.
	Software *reconcile.Software
	// Network is the network reconciler of Applier; its WireGuard public keys go into the check-in (plan M22 decision
	// 32). Nil: no network report.
	Network *reconcile.Network
	// Shield holds himmelblaud stopped around the package transactions of the reconcilers and of self-service
	// (PDK-983); Run finishes a hold an earlier agent process left behind. Nil: no shield.
	Shield *reconcile.NSSShield
	// SelfService serves the self-service socket and runs the operations users ask for (plan M13b decisions 11–14);
	// nil serves no self-service.
	SelfService *selfservice.Service
	// Commands executes the commands of check-ins; nil means the handlers of this build (commands.Handlers).
	Commands *commands.Executor
	// Events receives the device events of the reconcilers; New connects it to the spool.
	Events *reconcile.Events
	// Sys is the device for the session tracking (plan M3b decision 11); nil disables it.
	Sys reconcile.System
	// Integrity checks Paddock's own device components each drift pass (ADR 0056); nil: not checked.
	Integrity *integrity.Checker
	// Accounts is the device for the managed local administrator (plan M4a decision 15); nil disables it.
	Accounts localadmin.System
	// LUKS runs the LUKS tools of the root volume (plan M4b decision 8); nil disables the luks reconciler.
	LUKS luks.Tools
	// Encrypt is the device the in-place encryption reads and changes (plan M8e); nil reports no eligibility and
	// refuses encrypt_disk.
	Encrypt encrypt.Host
	// EncryptModule is the embedded dracut module of the in-place encryption (plan M8e §6.4); nil refuses encrypt_disk.
	EncryptModule fs.FS
	// FollowLogins sends the PAM session openings of the device until ctx ends (journal); nil: none.
	FollowLogins func(ctx context.Context, out chan<- localadmin.Login)
	Spool        *spool.Spool    // nil: the agent's own spool below Layout
	Triggers     <-chan struct{} // immediate check-in requests (network up, resume, SIGHUP)
	// Revoke hands a revocation envelope to paddock-revoke and returns its refusal reason ("" when it executed) and
	// whether it only stored the token (a self-lock token, PDK-1145); nil runs the installed paddock-revoke (plan M4c
	// decision 11).
	Revoke func(ctx context.Context, envelope []byte) (refused string, stored bool, err error)
	// SelfLock runs the stored self-lock token with paddock-revoke after elapsed (the dead man's switch); nil runs the
	// installed paddock-revoke.
	SelfLock func(ctx context.Context, envelope []byte, elapsed time.Duration) (refused string, err error)
	// RevokeCapabilities returns what the installed paddock-revoke understands (`paddock-revoke capabilities`); nil
	// runs the installed paddock-revoke.
	RevokeCapabilities func(ctx context.Context) ([]string, error)
	// Uptime returns the time since boot including suspend and the boot ID; nil reads /proc.
	Uptime func() (time.Duration, string, error)
	// RebootInhibitors lists logind's inhibitors for the reboot manager (plan M20 decision 8a); nil reads the system
	// bus, or nothing below a test root (no restart then).
	RebootInhibitors func(ctx context.Context) ([]reboot.Inhibitor, error)
	// Notify shows a desktop notification on the user sessions; nil shows none.
	Notify func(ctx context.Context, msg string)
	// Supervisor returns the PID of paddock-supervisor and Signal sends it SIGUSR1 (tests replace both).
	Supervisor func() (int, error)
	Signal     func(pid int) error
	// RunUnit runs systemd-run to start a transient unit (the supervisor upgrade, plan M8d decision 31); nil runs it.
	RunUnit func(ctx context.Context, name string, args ...string) error
	// Executable is the running binary the uninstall copies (tests); "" asks the OS.
	Executable string
	// NoExec reports whether the file system holding a directory is mounted noexec; nil asks statfs.
	NoExec func(dir string) (bool, error)
	// SupervisorVersion runs `paddock-supervisor version`; nil runs the installed supervisor ("" when it is not
	// installed).
	SupervisorVersion func(ctx context.Context) (string, error)
	// Download fetches a package from the package store with at most limit bytes; nil uses Client.Download.
	Download func(ctx context.Context, url string, limit int64) ([]byte, error)
	Now      func() time.Time
	// Monotonic measures durations within the process, unaffected by wall-clock steps (tests set it apart from Now to
	// step the wall clock); nil uses Now, whose time.Now readings carry the monotonic clock.
	Monotonic func() time.Time
	Rand      func() float64 // uniform in [0, 1)
	// Sleep waits d or until ctx ends; nil waits.
	Sleep func(ctx context.Context, d time.Duration) error
}

// Agent is the run loop. All state is owned by the goroutine that calls Run.
type Agent struct {
	d       Deps
	st      state.State
	current *bundle.Bundle // last applied bundle (drift loop)
	// uninstallWait is the last logged hold of the removal of Paddock, so the tick logs a wait once per change.
	uninstallWait string
	failures      int
	lastAttempt   time.Time
	// skippedSessions bounds the log of skipped sessions to one line per session (PDK-774).
	skippedSessions sessions.SkipLog
	localAdmin      *localadmin.Manager
	luks            *reconcile.LUKS
	// ticketAccepted is set by a check-in that accepted a time ticket: the loop restarts the dead man's switch ticks
	// from it, so that the count reaches each lead time at a tick, not up to a tick later (gate R6).
	ticketAccepted bool
	// installJobs feeds the install worker, installDone returns its results to the loop (plan M5b decision 7).
	installJobs chan installJob
	installDone chan installDone
	// updateRequested is whether the last check-in's offer was requested by an administrator (plan M8d decision 23):
	// under the manual policy it allows the fleetd and supervisor upgrades of that check-in.
	updateRequested bool
	// fleetTokenSent is fleetd's device token of the last check-in that returned HTTP 200; memory only, so a restarted
	// agent sends the token once more (ADR 0057, H3).
	fleetTokenSent string
	// secretsKeySent is the encryption key (base64) of the last check-in that returned HTTP 200 with it, and
	// secretsKeyFailed the last failure to load or create the key, logged once per change (plan M22 decision 16). Memory
	// only: a restarted agent sends the key once more and the server finds it unchanged.
	secretsKeySent   string
	secretsKeyFailed string
	// keyFileReported holds, per key file path, the finding already reported, so one finding is sent once.
	keyFileReported map[string]string
	// policySkipped is the last offered version the manual policy declined, so that it is logged once per version.
	policySkipped string
	// supervisorSkipped is the last supervisor package version and reason not installed, logged once.
	supervisorSkipped string
	// integrityFailed is the first failure of the integrity bookkeeping per key (integrityRetry).
	integrityFailed map[string]time.Time
	// markerSeen is the first sighting of the current supervisor-upgrade.json (supervisorMarker).
	markerSeen markerSeen
	// conversionJobs feeds the conversion worker (plan M8e decision 12); conversionCalls carries its reads and changes
	// of the state to the loop; conversionBusy is set while a preparation is queued or runs.
	conversionJobs  chan struct{}
	conversionCalls chan func()
	conversionBusy  bool
	// helperRunning is whether the background reencryption's unit was running at the last full pass (plan M8e decision
	// 22); helperNoExecLogged and helperLimitLogged log a launch that cannot happen once per start.
	helperRunning bool
	// enrollmentDeferred is health.disk.conversion.enrollment_deferred as the last full pass found it (plan M8e
	// amendment 2026-10-22, item 22); reencryptLogged logs stop condition S15 once per start; noticeCheckAt is when the
	// completed notice may read the header again.
	enrollmentDeferred string
	reencryptLogged    bool
	noticeCheckAt      time.Time
	// initrdFailures and initrdRetryAt are the backoff of the converted disk's initrd work and of a cleanup;
	// finishCancel cancels a regeneration the worker runs, at a revocation hand-over (PDK-374).
	initrdFailures int
	initrdRetryAt  time.Time
	finishCancel   context.CancelFunc
	// bootConverted is a boot result ok seen since the start: this boot opened the converted disk through the module,
	// so no "not LUKS" answer leads to a cleanup until the next start (amendment 2026-10-21, item 13).
	bootConverted bool
	// neutralizeReported and restoreReported are the reasons of the last disk.conversion_neutralize_failed and
	// disk.conversion_unlock_restore_failed emitted since the start; "" after a disarm or reinstall that succeeded
	// (reportOnce, PDK-482). They are accessed on the run loop.
	neutralizeReported string
	restoreReported    string
	// helperLaunched is a helper this start launched or saw running whose end the agent has not recorded yet: an end
	// without a result counts as a failed run.
	helperLaunched     bool
	helperNoExecLogged bool
	helperLimitLogged  bool
	// lastSoftwareDigest and lastSoftwareFullAt are the software items the server has (plan M13a decision 27);
	// softwarePending is the digest of the items the check-in in flight carries, "" when it carries none.
	lastSoftwareDigest string
	lastSoftwareFullAt time.Time
	softwarePending    string
	// lastNetworkDigest and lastNetworkSentAt are the WireGuard keys the server has (plan M22 decision 32);
	// networkPending is the digest of the keys the check-in in flight carries ("" for none) while networkInFlight.
	lastNetworkDigest string
	lastNetworkSentAt time.Time
	networkPending    string
	networkInFlight   bool
	// diagnosticsJobs feeds the diagnostics worker, one collection at a time; diagnosticsDone returns its results to
	// the loop (plan M12 decision 10).
	diagnosticsJobs chan diagnosticsJob
	diagnosticsDone chan diagnosticsDone
	// reboot is the reboot manager (plan M20 decisions 5–13), evaluated on the run loop every RebootTick.
	reboot *reboot.Manager
}

// Load reads configuration, trust anchor, identity and state from the layout.
func Load(l paths.Layout) (Deps, error) {
	cfg, err := config.LoadAgent(l.AgentConfig())
	if err != nil {
		return Deps{}, err
	}
	trust, err := config.LoadTrust(l.Trust())
	if err != nil {
		return Deps{}, err
	}
	key, err := identity.Load(l.IdentityKey())
	if err != nil {
		return Deps{}, err
	}
	c, err := client.NewRedialing(cfg.ServerURL, cfg.Proxy, key)
	if err != nil {
		return Deps{}, err
	}
	managed, err := reconcile.LoadManaged(l.Managed())
	if err != nil {
		return Deps{}, err
	}
	sys := reconcile.OS{Root: l.Root}
	events := &reconcile.Events{}
	actions := &reconcile.UnitActions{Sys: sys, LockFile: l.Join(reconcile.UnitActionsLock)}
	shield := &reconcile.NSSShield{Sys: sys, Events: events, LockFile: l.Join(reconcile.NSSShieldLock),
		DpkgBusy: reconcile.FrontendLockBusy(l.Join(reconcile.DpkgFrontendLock)), Actions: actions}
	ApplyDevShieldDurations(shield)
	pkgSys := reconcile.Shielded{System: sys, Shield: shield}
	inventory := &reconcile.Inventory{Sys: pkgSys, Events: events, Download: c.Download, BundlesURL: BundlesURL(cfg.ServerURL)}
	software := &reconcile.Software{Sys: pkgSys, Events: events}
	network := &reconcile.Network{Sys: sys, Events: events, EncryptionKey: func() ([]byte, error) {
		k, _, err := identity.LoadOrCreateGuardedEncryptionKey(l.EncryptionKey())
		return k.Private, err
	}}
	integ := integrity.New(l, sys)
	d := Deps{
		Layout: l, Config: cfg, Trust: trust, Key: key, Client: c, Events: events, Sys: sys, Accounts: sys, Inventory: inventory,
		Software: software, Network: network, Shield: shield, Integrity: integ,
		Applier: apply.New(pkgSys, managed, events).WithInventory(inventory).
			WithWatch(&reconcile.Watch{Sys: sys, Events: events, Actions: actions,
				Runs: &reconcile.UnitRuns{Sys: sys, Path: reconcile.WatchRunsRecord}}).WithSoftware(software).WithNetwork(network).WithNSSShield(shield).
			WithUnitActions(actions).WithLoginRuns(&reconcile.UnitRuns{Sys: sys, Path: reconcile.LoginRunsRecord}).WithFileGuard(integ),
	}
	if l.Root == "" || l.Root == "/" {
		d.FollowLogins = localadmin.FollowJournal
		d.LUKS = luks.OS{}
		d.Encrypt = encrypt.OS{}
		d.EncryptModule = encrypt.Module()
		d.Notify = func(ctx context.Context, msg string) { notifySessions(ctx, sys.Loginctl, runTool, msg) }
		d.SelfService = selfservice.New(selfservice.Config{Sys: pkgSys, Packages: software, Version: buildinfo.Version})
	}
	return d, nil
}

// The shield's hold times in a development build: the safety timer fires after 5 minutes instead of 12.
const (
	DevNSSShieldMaxHold    = 4 * time.Minute
	DevNSSShieldTimerGrace = time.Minute
)

// ApplyDevShieldDurations gives the shield of a development build the shorter hold and timer (plan M5a N3.4), for
// the agent and `paddockd updates run` alike (N6.1); a release build keeps the defaults.
func ApplyDevShieldDurations(s *reconcile.NSSShield) {
	if buildinfo.Dev {
		// The system gates kill the holder during a hold and wait for the safety timer (decisions §45).
		s.MaxHold, s.TimerGrace = DevNSSShieldMaxHold, DevNSSShieldTimerGrace
	}
}

// New creates the run loop. It writes nothing: `paddockd plan` uses it from a second process, so the start-time
// work runs in Run.
func New(d Deps) (*Agent, error) {
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.Rand == nil {
		d.Rand = rand.Float64 //nolint:gosec // jitter, not a secret
	}
	if d.Health == nil {
		d.Health = health.NewState(buildinfo.Version)
	}

	st, err := state.Load(d.Layout.State())
	if err != nil {
		return nil, err
	}
	a := &Agent{d: d, st: st, installJobs: make(chan installJob, installQueue), installDone: make(chan installDone, installQueue),
		conversionJobs: make(chan struct{}, 1), conversionCalls: make(chan func()),
		diagnosticsJobs: make(chan diagnosticsJob, diagnosticsQueue), diagnosticsDone: make(chan diagnosticsDone, diagnosticsQueue)}
	if d.Applier != nil {
		// Through a.d: tests replace the clock after New.
		d.Applier.WithClock(func() time.Time { return a.d.Now() })
	}
	if d.Inventory != nil {
		d.Inventory.UpdatesAllowed = a.updatesAllowed
		d.Inventory.AnnounceReset = a.announceFleetReset
	}
	if d.Software != nil {
		d.Software.ServerReachable = a.serverReachable
	}
	a.localAdmin = &localadmin.Manager{Sys: d.Accounts, Escrow: escrowClient{a}, State: &a.st.LocalAdmin, Save: a.persist,
		Emit: a.event, Result: a.commandResult, Now: d.Now}
	if d.LUKS != nil {
		a.luks = a.luksReconciler()
	}
	if a.d.Commands == nil {
		a.d.Commands = commands.New(commands.Handlers(map[string]commands.Handler{
			command.TypeRotateAdminPassword: a.rotateCommand,
			command.TypeDeleteSelfLock:      a.deleteSelfLock,
			command.TypeInstallNow:          a.installNowCommand,
			command.TypeUninstall:           a.uninstallCommand,
			command.TypeEncryptDisk:         a.encryptDiskCommand,
			command.TypeEncryptDiskAbort:    a.encryptDiskAbortCommand,
			command.TypeCollectStatus:       a.collectStatusCommand,
		}), d.Now)
	}
	if a.d.Spool == nil {
		a.d.Spool = a.newSpool()
	}
	if a.d.Events != nil {
		a.d.Events.Emit = a.event
		a.d.Events.EmitAt = a.eventAt
	}
	if a.d.Integrity != nil {
		a.d.Integrity.Now = d.Now
		a.d.Integrity.Emit = func(file, reason string) {
			a.event(protocol.EventTamperProtectedFileChanged, protocol.TamperProtectedFileChanged{File: file, Reason: reason})
		}
	}
	if a.d.Revoke == nil {
		a.d.Revoke = func(ctx context.Context, envelope []byte) (string, bool, error) {
			return runRevoke(ctx, a.d.Layout.RevokeBinary(), envelope)
		}
	}
	if a.d.SelfLock == nil {
		a.d.SelfLock = func(ctx context.Context, envelope []byte, elapsed time.Duration) (string, error) {
			refused, _, err := runRevoke(ctx, a.d.Layout.RevokeBinary(), envelope, "--elapsed-seconds", strconv.FormatInt(int64(elapsed/time.Second), 10))
			return refused, err
		}
	}
	if a.d.RevokeCapabilities == nil {
		a.d.RevokeCapabilities = func(ctx context.Context) ([]string, error) {
			return revokeCapabilities(ctx, a.d.Layout.RevokeBinary())
		}
	}
	if a.d.Uptime == nil {
		a.d.Uptime = procUptime
	}
	a.reboot = a.newRebootManager()
	if a.d.SelfService != nil {
		a.d.SelfService.SetReboot(a.reboot)
	}
	if a.d.Supervisor == nil {
		a.d.Supervisor = func() (int, error) { return update.SupervisorPID(a.d.Layout) }
	}
	if a.d.Signal == nil {
		a.d.Signal = update.Notify
	}
	if a.d.RunUnit == nil {
		a.d.RunUnit = runUnit
	}
	if a.d.NoExec == nil {
		a.d.NoExec = noexec
	}
	if a.d.SupervisorVersion == nil {
		a.d.SupervisorVersion = func(ctx context.Context) (string, error) { return supervisorVersion(ctx, a.d.Layout) }
	}
	if a.d.Sleep == nil {
		a.d.Sleep = sleepCtx
	}
	if a.d.Download == nil && a.d.Client != nil {
		a.d.Download = a.d.Client.Download
	}
	a.refreshHealth()
	a.loadCurrent()
	a.d.Applier.SetPrevious(a.current)
	return a, nil
}

// Run serves the health socket and runs the check-in loop until ctx ends.
func (a *Agent) Run(ctx context.Context) error {
	// Here and not in New: New also serves `paddockd plan`, a second process that could remove a release the daemon
	// is staging before its request.json exists (PDK-075) or report the daemon's running install_now as interrupted
	// and race its state writes (PDK-081).
	a.sweepStaging()
	a.sweepDiagnostics()
	// Before any pass: a hold that an earlier process left (it died during a package transaction) is finished and
	// reported first, so that himmelblaud runs again even if the safety timer has not fired yet (decisions §45).
	a.d.Shield.Recover(ctx)
	a.reportInterruptedInstalls()
	// Before the first integrity pass, and here and not in New for the same reason (plan M5a amendment 2026-11-17 f).
	a.d.Applier.ConfirmPrevious()
	// Before enrollment completes, so the first check-in of a new device already reports the key.
	a.encryptionKey(ctx)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// Registered before wg.Wait, so it runs after the diagnostics worker is joined and nothing sends any more.
	defer a.drainDiagnostics()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := health.Serve(ctx, a.d.Layout.Socket(), a.d.Health); err != nil {
			slog.ErrorContext(ctx, "health socket failed", "error", err)
		}
	}()
	defer wg.Wait()
	if a.d.SelfService != nil {
		a.refreshSelfService()
		a.d.SelfService.Start(ctx)
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := a.d.SelfService.Serve(ctx, a.d.Layout.SelfServiceSocket()); err != nil {
				slog.ErrorContext(ctx, "self-service socket failed", "error", err)
			}
		}()
	}
	if err := a.waitActive(ctx); err != nil {
		return err
	}
	// Here and not in New: reboot.performed of decision 11 is reported once, by the daemon.
	a.reboot.Start(ctx)
	a.tickReboot(ctx)
	if a.d.Sys != nil {
		// Not waited for: an installation in progress outlives the run loop (runInstalls).
		go a.runInstalls(ctx)
		wg.Add(1)
		go func() {
			defer wg.Done()
			a.runDiagnostics(ctx)
		}()
	}
	// Before the worker starts: the I2 check of plan M8e §14.10 decides before a preparation is re-queued.
	a.startConversion(ctx)
	if a.d.Encrypt != nil {
		// Not waited for, like the install worker: a running apt-get or dracut outlives the run loop.
		go a.runConversions(ctx)
	}
	logins := make(chan localadmin.Login, 16)
	if a.d.FollowLogins != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			a.d.FollowLogins(ctx, logins)
		}()
	}
	return a.loop(ctx, logins)
}

func (a *Agent) loop(ctx context.Context, logins <-chan localadmin.Login) error {
	next := time.NewTimer(0) // check in at start
	defer next.Stop()
	localAdmin := time.NewTicker(localadmin.PollInterval)
	defer localAdmin.Stop()
	drift := time.NewTicker(a.d.Config.DriftInterval)
	defer drift.Stop()
	// The integrity check runs at start and on its own ticker, capped so that its bounds hold (plan M5a R15.5).
	integrityStart := time.NewTimer(0)
	defer integrityStart.Stop()
	integrityTick := time.NewTicker(a.integrityInterval())
	defer integrityTick.Stop()
	sessionPoll := time.NewTicker(SessionPoll)
	defer sessionPoll.Stop()
	dms := time.NewTicker(DMSTick)
	defer dms.Stop()
	rebootTick := time.NewTicker(RebootTick)
	defer rebootTick.Stop()
	guardTick := time.NewTicker(NetworkGuardTick)
	defer guardTick.Stop()
	nextAt := a.d.Now()
	var selfService <-chan protocol.SoftwareSelfService
	var requests <-chan protocol.SoftwareRequest
	var withdrawals <-chan protocol.SoftwareRequestWithdrawn
	if a.d.SelfService != nil {
		selfService = a.d.SelfService.Events()
		requests = a.d.SelfService.Requests()
		withdrawals = a.d.SelfService.Withdrawals()
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case ev := <-selfService:
			a.event(protocol.EventSoftwareSelfService, ev)
		case ev := <-requests:
			a.event(protocol.EventSoftwareRequest, ev)
		case ev := <-withdrawals:
			a.event(protocol.EventSoftwareRequestWithdrawn, ev)
		case <-drift.C:
			a.drift(ctx)
			a.refreshSelfService()
			a.tickLUKS(ctx, true)
			a.tickConversion(ctx)
			a.reportUpdateRuns(ctx)
		case <-integrityStart.C:
			a.tickIntegrity(ctx)
		case <-integrityTick.C:
			a.tickIntegrity(ctx)
		case d := <-a.installDone:
			a.finishInstall(d)
		case d := <-a.diagnosticsDone:
			a.finishDiagnostics(d)
		case fn := <-a.conversionCalls:
			fn()
		case <-sessionPoll.C:
			a.trackSessions(ctx)
			a.tickConversionSessions(ctx)
			a.handleReleaseRequest(ctx)
			a.launchReleased(ctx)
			a.softwareSessions(ctx)
		case <-dms.C:
			a.tickDMS(ctx)
		case <-rebootTick.C:
			a.tickReboot(ctx)
		case <-guardTick.C:
			if a.d.Network != nil {
				a.d.Network.GuardTick(ctx, a.st.DeviceID)
			}
		case <-localAdmin.C:
			a.tickLocalAdmin(ctx)
			a.tickLUKS(ctx, false)
		case l := <-logins:
			a.localAdminLogin(l)
		case <-a.d.Triggers:
			if at := triggered(a.d.Now(), a.lastAttempt, a.d.Rand()); at.Before(nextAt) {
				nextAt = at
				next.Reset(at.Sub(a.d.Now()))
			}
		case <-next.C:
			d := a.Cycle(ctx)
			nextAt = a.d.Now().Add(d)
			next.Reset(d)
			if a.ticketAccepted {
				a.ticketAccepted = false
				dms.Reset(DMSTick)
			}
			a.tickLocalAdmin(ctx)
			a.tickLUKS(ctx, true)
			a.tickConversion(ctx)
		}
	}
}

// waitActive returns once the device is active; while the enrollment is pending it polls the enrollment status.
func (a *Agent) waitActive(ctx context.Context) error {
	delay := enroll.FirstPoll
	for a.st.Status != state.StatusActive {
		switch {
		case a.st.Status == state.StatusRejected:
			slog.WarnContext(ctx, "the enrollment of this device was rejected; the agent stays idle")
		case a.st.EnrollmentID == "":
			slog.InfoContext(ctx, "device not enrolled; waiting for `paddockd enroll`")
		default:
			if _, err := enroll.Poll(ctx, a.d.Layout, a.d.Client, &a.st); err != nil {
				slog.WarnContext(ctx, "enrollment status unavailable", "error", err)
			}
			a.refreshHealth()
			if a.st.Status == state.StatusActive {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
		delay = min(2*delay, enroll.MaxPoll)
		if st, err := state.Load(a.d.Layout.State()); err == nil && st.EnrollmentID != a.st.EnrollmentID {
			a.st = st // `paddockd enroll` ran meanwhile
		}
	}
	return nil
}

// Cycle runs one check-in and returns the time until the next one.
func (a *Agent) Cycle(ctx context.Context) time.Duration { return a.cycle(ctx, false) }

// cycle is Cycle; probe marks the check-in the WireGuard guard asked for (plan M22 decision 60).
func (a *Agent) cycle(ctx context.Context, probe bool) time.Duration {
	a.lastAttempt = a.d.Now()
	req := a.checkinRequest(ctx)
	resp, err := a.d.Client.Checkin(ctx, a.st.DeviceID, a.st.Seq, req)
	if err != nil {
		a.failures++
		var retryAfter time.Duration
		var apiErr *client.APIError
		if errors.As(err, &apiErr) {
			retryAfter = apiErr.RetryAfter
		}
		d := afterFailure(a.failures, a.d.Rand(), retryAfter)
		slog.WarnContext(ctx, "check-in failed", "error", err, "failures", a.failures, "retry_in", d.Round(time.Second))
		if !errors.As(err, &apiErr) || apiErr.Status == http.StatusBadGateway || apiErr.Status == http.StatusServiceUnavailable ||
			apiErr.Status == http.StatusGatewayTimeout {
			a.markCheckinFailed()
		}
		a.setError(fmt.Sprintf("check-in: %v", err))
		if noResponse(err) {
			// Before the guard: its probe must not reuse a connection stuck in a dead route (PDK-1460).
			a.d.Client.DropConnections()
		}
		if a.networkGuard(ctx, probe, !noResponse(err)) {
			return a.cycle(ctx, true)
		}
		return d
	}
	a.failures = 0
	a.networkGuard(ctx, probe, true)
	a.fleetCheckedIn(req)
	if req.SecretsPublicKey != "" {
		a.secretsKeySent = req.SecretsPublicKey
	}
	a.softwareDelivered()
	a.networkDelivered()
	if err := a.checkedIn(resp); err != nil {
		slog.ErrorContext(ctx, "storing check-in state failed", "error", err)
		a.setError(err.Error())
	} else {
		a.setError("")
	}
	a.reportUpdate()
	a.reportSupervisorUpgrade()
	a.handleBundle(ctx, resp.Bundle)
	a.ticketAccepted = a.acceptTicket(resp.TimeTicket) || a.ticketAccepted
	a.handleCommands(ctx, resp.Commands)
	a.handleUpdate(ctx, resp.AgentUpdate)
	a.handleSupervisorPackage(ctx)
	a.flush(ctx)
	a.postResults(ctx)
	a.launchUninstall(ctx)
	a.clearUpdateResult()
	a.clearSupervisorResult()
	return afterSuccess(resp.NextCheckinS, a.d.Rand())
}

// checkinRequest carries the health report, which includes the device's sudo flavor (shown on the device detail) and a
// pending reboot.
func (a *Agent) checkinRequest(ctx context.Context) protocol.CheckinRequest {
	a.refreshSudoFlavor(ctx)
	a.refreshRebootRequired()
	a.refreshRevokeCapabilities(ctx)
	a.refreshComponents(ctx)
	a.refreshHostname(ctx)
	report := a.d.Health.Report()
	a.softwareCheckin(ctx, &report)
	a.networkCheckin(&report)
	health, err := json.Marshal(report)
	if err != nil {
		health = nil
	}
	return protocol.CheckinRequest{
		AppliedBundleVersion: a.st.AppliedBundleVersion, AgentVersion: buildinfo.Version,
		SchemaVersions: apply.SchemaVersions, EventSeqHigh: a.st.EventSeq, Arch: runtime.GOARCH, Health: health,
		OSRelease: a.osRelease(ctx), FleetDeviceToken: a.fleetDeviceToken(), FleetEnrollmentResetAt: a.fleetResetAnnounced(),
		SecretsPublicKey: a.secretsPublicKey(ctx),
	}
}

// encryptionKey loads the device encryption key and creates it when the file is missing (plan M22 decision 16). A
// failure is logged once per distinct error, never with key material, and the agent goes on without the key (fail
// safe): the server then delivers no resource that needs a secret.
func (a *Agent) encryptionKey(ctx context.Context) (identity.EncryptionKey, bool) {
	a.reportKeyFile(ctx, identity.CheckKeyFile(a.d.Layout.IdentityKey()), false)
	k, c, err := identity.LoadOrCreateGuardedEncryptionKey(a.d.Layout.EncryptionKey())
	a.reportKeyFile(ctx, c, true)
	if err != nil {
		if msg := err.Error(); msg != a.secretsKeyFailed {
			a.secretsKeyFailed = msg
			slog.ErrorContext(ctx, "device encryption key unavailable", "error", err)
		}
		return identity.EncryptionKey{}, false
	}
	a.secretsKeyFailed = ""
	return k, true
}

// reportKeyFile reports a key file that is not a regular file of the agent's user with mode 0600 as a tamper finding,
// once per distinct finding. refused tells that the file is not used when the check says so: an encryption key that
// is refused degrades like a missing one (no secrets are delivered) but is never replaced, so the evidence stays.
// sign.key is repaired where possible and reported but always kept in use (refused false): without it the device
// could neither authenticate nor report the finding, so refusing would take the device off the server (design
// contract 8).
func (a *Agent) reportKeyFile(ctx context.Context, c identity.KeyFileCheck, refused bool) {
	path := c.Path
	if c.Finding == "" {
		delete(a.keyFileReported, path)
		return
	}
	if a.keyFileReported[path] != c.Finding {
		if a.keyFileReported == nil {
			a.keyFileReported = map[string]string{}
		}
		a.keyFileReported[path] = c.Finding
		slog.WarnContext(ctx, "key file is not a regular file of the agent's user with mode 0600",
			"file", path, "finding", c.Finding, "repaired", c.Repaired, "refused", c.Refuse && refused, "repair_error", c.RepairErr)
		a.event(protocol.EventTamperProtectedFileChanged, protocol.TamperProtectedFileChanged{
			File: path, Reason: protocol.TamperReasonKeyFileInsecure})
	}
}

// secretsPublicKey returns the encryption key's public half for the check-in while no check-in with it succeeded,
// else "". The key file is read each time, so a key replaced while the agent runs is reported at the next check-in.
func (a *Agent) secretsPublicKey(ctx context.Context) string {
	k, ok := a.encryptionKey(ctx)
	if !ok {
		return ""
	}
	if pub := base64.StdEncoding.EncodeToString(k.Public); pub != a.secretsKeySent {
		return pub
	}
	return ""
}

// fleetResetAnnounce bounds how long the agent announces fleetd's enrollment reset (ADR 0057, H14).
const fleetResetAnnounce = 24 * time.Hour

// fleetDeviceToken returns fleetd's device token when it has the documented format and differs from the token of the
// last successful check-in, else "". The token is a credential for the inventory system's device endpoints: it is
// never logged or stored.
func (a *Agent) fleetDeviceToken() string {
	if a.d.Sys == nil {
		return ""
	}
	data, _, err := a.d.Sys.ReadFile(reconcile.FleetdDeviceTokenFile)
	token := strings.Trim(string(data), " \t\r\n")
	if err != nil || !protocol.ValidFleetDeviceToken(token) || token == a.fleetTokenSent {
		return ""
	}
	return token
}

// fleetResetAnnounced returns the announced enrollment reset while it is younger than fleetResetAnnounce, and drops it
// afterwards.
func (a *Agent) fleetResetAnnounced() *time.Time {
	if a.st.FleetResetAt != nil && a.d.Now().Sub(*a.st.FleetResetAt) >= fleetResetAnnounce {
		a.st.FleetResetAt = nil
	}
	return a.st.FleetResetAt
}

// fleetCheckedIn records what a check-in that returned HTTP 200 reported about fleetd: its token is not sent again, and
// the announced reset ends once a token written after it was reported. checkedIn persists the state.
func (a *Agent) fleetCheckedIn(req protocol.CheckinRequest) {
	if req.FleetDeviceToken == "" {
		return
	}
	a.fleetTokenSent = req.FleetDeviceToken
	if a.st.FleetResetAt == nil || a.d.Sys == nil {
		return
	}
	if _, info, err := a.d.Sys.ReadFile(reconcile.FleetdDeviceTokenFile); err == nil && info != nil &&
		info.ModTime().After(*a.st.FleetResetAt) {
		a.st.FleetResetAt = nil
	}
}

// announceFleetReset persists the time of fleetd's enrollment reset before the reset removes anything
// (reconcile.Inventory.AnnounceReset).
func (a *Agent) announceFleetReset(at time.Time) error {
	at = at.UTC()
	a.st.FleetResetAt = &at
	return state.Save(a.d.Layout.State(), a.st)
}

// osRelease reports ID and VERSION_ID of the system with each check-in, so that the server follows a distribution
// upgrade (PDK-695). Without a readable os-release the field is left out and the server keeps its value (fail safe).
func (a *Agent) osRelease(ctx context.Context) map[string]string {
	if a.d.Sys == nil {
		return nil
	}
	vars, err := reconcile.ReadOSRelease(a.d.Sys)
	if err != nil {
		slog.DebugContext(ctx, "os-release unknown", "error", err)
		return nil
	}
	if vars["ID"] == "" || vars["VERSION_ID"] == "" {
		return nil
	}
	return map[string]string{"id": vars["ID"], "version_id": vars["VERSION_ID"]}
}

// refreshHostname reports the kernel (transient) hostname in the health report (plan M8h decision 8): the server
// keeps it as the device's reported hostname. A failed read keeps the last value.
func (a *Agent) refreshHostname(ctx context.Context) {
	name, err := os.Hostname()
	if err != nil {
		slog.DebugContext(ctx, "hostname unknown", "error", err)
		return
	}
	a.d.Health.Update(func(r *health.Report) { r.Hostname = name })
}

// refreshSudoFlavor detects the active sudo implementation for the health report; a failed detection keeps the last
// value.
func (a *Agent) refreshSudoFlavor(ctx context.Context) {
	if a.d.Sys == nil {
		return
	}
	flavor, _, err := reconcile.SudoFlavor(ctx, a.d.Sys)
	if err != nil {
		slog.DebugContext(ctx, "sudo flavor unknown", "error", err)
		return
	}
	a.d.Health.Update(func(r *health.Report) { r.SudoFlavor = string(flavor) })
}

// checkedIn persists the new sequence number first (clone detection depends on it) and marks the check-in for the
// supervisor's probation.
func (a *Agent) checkedIn(resp protocol.CheckinResponse) error {
	now := a.d.Now().UTC()
	a.st.Seq, a.st.LastCheckinAt = resp.Seq, &now
	if err := state.Save(a.d.Layout.State(), a.st); err != nil {
		return err
	}
	a.refreshHealth()
	return fsutil.WriteFile(a.d.Layout.LastCheckin(), []byte(now.Format(time.RFC3339Nano)+"\n"), 0o644, 0o755)
}

// markCheckinFailed records a check-in that did not reach the server, for the supervisor upgrade helper (design
// contract 8). A failure to write it is logged only: the helper then counts a rollback as permanent, never the reverse.
func (a *Agent) markCheckinFailed() {
	at := a.d.Now().UTC().Format(time.RFC3339Nano) + "\n"
	if err := fsutil.WriteFile(a.d.Layout.LastCheckinFailed(), []byte(at), 0o644, 0o755); err != nil {
		slog.Warn("recording the failed check-in failed", "error", err)
	}
}

func (a *Agent) setError(msg string) {
	a.d.Health.Update(func(r *health.Report) {
		r.LastError = msg
		if r.Status != health.StatusNotEnrolled {
			r.Status = health.StatusOK
			if msg != "" {
				r.Status = health.StatusDegraded
			}
		}
	})
}

func (a *Agent) refreshHealth() {
	a.d.Health.Update(func(r *health.Report) {
		r.LastCheckinAt, r.LastBundleVersion = a.st.LastCheckinAt, a.st.AppliedBundleVersion
		if a.st.Status == state.StatusActive && r.Status == health.StatusNotEnrolled {
			r.Status = health.StatusOK
		}
	})
}

// State returns a copy of the agent state (tests).
func (a *Agent) State() state.State { return a.st }
