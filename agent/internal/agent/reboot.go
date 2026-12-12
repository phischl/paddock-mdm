package agent

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"time"

	"github.com/phischl/paddock-mdm/agent/internal/desktop"
	"github.com/phischl/paddock-mdm/agent/internal/health"
	"github.com/phischl/paddock-mdm/agent/internal/osupdates"
	"github.com/phischl/paddock-mdm/agent/internal/reboot"
	"github.com/phischl/paddock-mdm/agent/internal/reconcile"
	"github.com/phischl/paddock-mdm/agent/internal/state"
	"github.com/phischl/paddock-mdm/agent/internal/update"
	"github.com/phischl/paddock-mdm/pkg/bundle"
)

// RebootTick is how often the reboot manager evaluates a pending restart: its warnings are 15 minutes apart at the
// closest, and a check-in may be an hour away while the server is unreachable.
const RebootTick = time.Minute

// A restart warning waits RebootNotifyWait for the user's answer (plan M20 decision 16); the manager counts it as
// shown when it is still waiting after rebootNotifySettle without an error, since notify-send only returns once the
// notification is closed.
const (
	RebootNotifyWait   = 10 * time.Minute
	rebootNotifySettle = 3 * time.Second
	rebootActionDefer  = "defer"
)

// Reasons the reboot manager holds a restart off (plan M20 decision 9), for its log.
const (
	rebootHeldConversion = "disk_conversion"
	rebootHeldUpdate     = "agent_update"
	rebootHeldUninstall  = "uninstall"
	rebootHeldRevocation = "revocation"
	rebootHeldPackages   = "package_operation"
	rebootHeldReportOnly = "report_only"
)

// errNoInhibitorSource keeps an agent below a test root off the host's system bus: without the inhibitor list no
// restart happens.
var errNoInhibitorSource = errors.New("logind inhibitors are not read below a test root")

// newRebootManager connects the reboot manager to the device and the run loop. Without the device (Sys nil) it only
// tracks the pending time.
func (a *Agent) newRebootManager() *reboot.Manager {
	c := reboot.Config{
		Path:       a.d.Layout.Join(reboot.StateFile),
		Flag:       func() bool { return osupdates.RebootRequired(a.d.Layout) },
		Policy:     a.rebootPolicy,
		Now:        a.d.Now,
		Uptime:     a.d.Uptime,
		Blocked:    a.rebootBlocked,
		Inhibitors: a.d.RebootInhibitors,
		Emit:       a.event,
		ReportOnly: a.reportOnly,
	}
	if c.Inhibitors == nil {
		c.Inhibitors = reboot.ListInhibitors
		if r := a.d.Layout.Root; r != "" && r != "/" {
			c.Inhibitors = func(context.Context) ([]reboot.Inhibitor, error) { return nil, errNoInhibitorSource }
		}
	}
	if sys := a.d.Sys; sys != nil {
		c.Systemctl = sys.Systemctl
		c.Sessions = func(ctx context.Context) ([]int, error) { return desktop.GraphicalUIDs(ctx, sys) }
		c.Notify = func(ctx context.Context, uid int, summary, body string) bool {
			res, err := desktop.NotifyUser(ctx, sys, uid, summary, body)
			return err == nil && res.Reached > 0
		}
		c.NotifyLater = func(ctx context.Context, uid int, summary, body, label string, onLater func()) bool {
			return notifyLater(ctx, sys, rebootNotifySettle, uid, summary, body, label, onLater)
		}
		c.Language = func() string { return desktop.Language(sys) }
	}
	return reboot.New(c)
}

// notifyLater shows the warning with a button and returns once it is shown; the answer comes later, in a goroutine of
// its own that ends with RebootNotifyWait. The button is the same deferral as the socket's.
func notifyLater(ctx context.Context, sys reconcile.System, settle time.Duration, uid int, summary, body, label string, onLater func()) bool {
	shown := make(chan bool, 1)
	go func() {
		action, err := desktop.NotifyUserAction(ctx, sys, uid, summary, body, map[string]string{rebootActionDefer: label}, RebootNotifyWait)
		shown <- err == nil
		if err == nil && action == rebootActionDefer {
			onLater()
		}
	}()
	select {
	case ok := <-shown:
		return ok
	case <-time.After(settle):
		return true
	case <-ctx.Done():
		return false
	}
}

// rebootPolicy is the reboot section of the applied bundle; nil without one (ADR 0058 decision 2: default off).
func (a *Agent) rebootPolicy() *bundle.Reboot {
	if a.current == nil {
		return nil
	}
	return a.current.Reboot
}

// tickReboot evaluates a pending restart and puts it into the health report (plan M20 decisions 5 and 13).
func (a *Agent) tickReboot(ctx context.Context) {
	a.refreshRebootRequired()
	status := a.reboot.Tick(ctx)
	a.d.Health.Update(func(r *health.Report) { r.Reboot = status })
}

// rebootBlocked returns why the device must not restart now (plan M20 decision 9), "" when nothing holds it off. The
// uptime guard is the reboot manager's own.
func (a *Agent) rebootBlocked(context.Context) string {
	switch {
	case a.conversionBusy || a.helperRunning || conversionActive(a.st.Conversion):
		return rebootHeldConversion
	case a.agentUpdateRuns() || a.supervisorMarkerHolds():
		return rebootHeldUpdate
	case a.st.PendingUninstall != nil:
		return rebootHeldUninstall
	case a.revocationPending(a.d.Now()):
		return rebootHeldRevocation
	case len(a.st.PendingInstalls) > 0 || reconcile.FrontendLockBusy(a.d.Layout.Join(reconcile.DpkgFrontendLock))():
		return rebootHeldPackages
	case a.reportOnly():
		return rebootHeldReportOnly
	}
	return ""
}

// conversionActive reports a disk conversion that is prepared or running, or whose cleanup is unfinished: a restart
// would start the encryption in the initrd or interrupt it.
func conversionActive(c *state.DiskConversion) bool {
	if c == nil {
		return false
	}
	switch c.Phase {
	case state.ConversionPreparing, state.ConversionPrepared, state.ConversionEncrypting:
		return true
	}
	return c.CleanupPending
}

// agentUpdateRuns reports an agent update waiting for the supervisor or a new agent version in its A/B trial: a
// restart or the removal of Paddock now would race the supervisor's switch or rollback (agent design contract 2, 4).
func (a *Agent) agentUpdateRuns() bool {
	return update.Pending(a.d.Layout) || exists(a.d.Layout.Probation())
}

// supervisorMarkerHolds reports a fresh supervisor-upgrade marker; an unreadable one counts as holding.
func (a *Agent) supervisorMarkerHolds() bool {
	holds, err := a.supervisorUpgradeHolds()
	return holds || err != nil
}

// exists reports whether path exists; any error other than not-exist counts as existing, so that a guard holds.
func exists(path string) bool {
	_, err := os.Lstat(path)
	return !errors.Is(err, fs.ErrNotExist)
}
