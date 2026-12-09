package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"github.com/phischl/paddock-mdm/agent/internal/fsutil"
	"github.com/phischl/paddock-mdm/agent/internal/release"
	"github.com/phischl/paddock-mdm/agent/internal/state"
	"github.com/phischl/paddock-mdm/agent/internal/uninstall"
	"github.com/phischl/paddock-mdm/pkg/command"
	"github.com/phischl/paddock-mdm/pkg/protocol"
)

// UninstallUnit is the transient unit the removal runs in, outside the supervisor's cgroup.
const UninstallUnit = "paddock-uninstall"

// revocationWindow: a revocation handed to paddock-revoke this recently refuses an uninstall (plan M8d decision 39).
const revocationWindow = 24 * time.Hour

// uninstallCommand accepts an uninstall command (plan M8d decision 39): it validates the params, refuses while a
// revocation was handed over within 24 hours or while an in-place encryption is pending (plan M8e decision 36),
// writes the plan and a copy of the running binary below /root/paddock-uninstall and marks the removal pending; the
// run loop starts it once the result was accepted.
func (a *Agent) uninstallCommand(ctx context.Context, c *command.Command) (string, map[string]any) {
	var p command.UninstallParams
	dec := json.NewDecoder(bytes.NewReader(c.Params))
	dec.DisallowUnknownFields()
	if dec.Decode(&p) != nil || (p.Mode != command.UninstallLeave && p.Mode != command.UninstallReset) ||
		(p.Mode == command.UninstallLeave && (p.ClearTPM || p.KeepLocalAdmin)) ||
		(p.Delivery != "" && p.Delivery != command.DeliveryOnline && p.Delivery != command.DeliveryReleaseFile) {
		return protocol.CommandFailed, map[string]any{"accepted": false, "reason": "invalid_params"}
	}
	now := a.d.Now()
	if a.revocationPending(now) {
		return protocol.CommandFailed, map[string]any{"accepted": false, "reason": "revocation_pending"}
	}
	if a.conversionPending(ctx) {
		return protocol.CommandFailed, map[string]any{"accepted": false, "reason": "conversion_pending"}
	}
	plan := uninstall.Plan{CommandID: c.CommandID, Mode: p.Mode, ClearTPM: p.ClearTPM, KeepLocalAdmin: p.KeepLocalAdmin,
		DeviceID: a.st.DeviceID, EventSeqBase: a.st.EventSeq, RequestedAt: c.IssuedAt}
	data, err := json.Marshal(plan)
	if err == nil {
		err = fsutil.WriteFile(a.d.Layout.UninstallPlan(), data, 0o600, 0o700)
	}
	if err == nil {
		err = a.copySelf()
	}
	if err != nil {
		slog.Error("preparing the uninstall failed", "command_id", c.CommandID, "error", err)
		return protocol.CommandFailed, map[string]any{"accepted": false, "reason": "helper_failed"}
	}
	a.st.PendingUninstall = &state.PendingUninstall{CommandID: c.CommandID, Mode: p.Mode}
	_ = a.persist()
	slog.Info("uninstall accepted; Paddock is removed once the result is reported", "command_id", c.CommandID, "mode", p.Mode)
	return protocol.CommandSucceeded, map[string]any{"accepted": true}
}

// copySelf copies the running paddockd to /root/paddock-uninstall/paddockd (0700): removing the paddock-agent package
// must not remove the binary the removal runs as.
func (a *Agent) copySelf() error {
	self := a.d.Executable
	if self == "" {
		var err error
		if self, err = os.Executable(); err != nil {
			return err
		}
	}
	bin, err := os.ReadFile(self) //nolint:gosec // the running binary
	if err != nil {
		return err
	}
	return fsutil.WriteFile(a.d.Layout.UninstallBinary(), bin, 0o700, 0o700)
}

// withdrawUninstall drops a pending uninstall whose result the server refused and removes its plan and binary copy.
func (a *Agent) withdrawUninstall(ctx context.Context) {
	p := a.st.PendingUninstall
	slog.WarnContext(ctx, "uninstall withdrawn by the server; Paddock stays installed", "command_id", p.CommandID)
	a.removeUninstallPreparation(ctx)
	a.st.PendingUninstall = nil
}

// removeUninstallPreparation removes the plan, the binary copy and the then empty directory of a removal that will
// not run.
func (a *Agent) removeUninstallPreparation(ctx context.Context) {
	uninstall.Discard(ctx, a.d.Layout.UninstallPlan(), a.d.Layout.UninstallBinary())
}

// launchUninstall starts the accepted removal once the server accepted its command result (2xx), or at once for a
// removal released by file (plan M20 decision 38), exactly once.
// LaunchedAt is saved only after systemd-run succeeded, so a crash before the start retries it. A start that fails is
// reported as agent.uninstalled with outcome helper_failed, and the mark is cleared. The start waits while a supervisor
// upgrade runs: its helper restores and restarts the previous supervisor on a rollback, which would bring back what
// the removal purged; the agent counts an upgrade without a result as failed after supervisorpkg.StaleAfter, so the
// wait ends.
func (a *Agent) launchUninstall(ctx context.Context) {
	p := a.st.PendingUninstall
	if p != nil && p.LaunchedAt != nil {
		a.reapStoppedUninstall(ctx)
		return
	}
	if p == nil || (!p.Released && (!p.Reported ||
		slices.ContainsFunc(a.st.CommandResults, func(r state.CommandResult) bool { return r.CommandID == p.CommandID }))) {
		return
	}
	if a.uninstallHold(ctx, p.CommandID) != "" {
		return
	}
	if err := a.helperExecutable(); err != nil {
		a.uninstallHelperFailed(ctx, err)
		return
	}
	err := a.d.RunUnit(ctx, "systemd-run", "--unit="+UninstallUnit, "--collect", "--no-block", "--property=KillMode=process",
		a.d.Layout.UninstallBinary(), "uninstall", "--plan", a.d.Layout.UninstallPlan())
	// The agent is being stopped (a supervisor restart cancels ctx and with it systemd-run): the start may not have
	// happened, and the next start launches the removal or adopts the running one instead of ending the request with
	// helper_failed.
	if err != nil && ctx.Err() != nil {
		slog.WarnContext(ctx, "starting the removal of Paddock interrupted; retrying at the next start", "command_id", p.CommandID, "error", err)
		return
	}
	// A crash between systemd-run and saving LaunchedAt reruns the launch while the removal still runs; systemd-run
	// then fails because the unit is loaded, and reporting helper_failed would end the request under the running
	// removal (review 2 finding E). The transient unit is Type=simple, so a running helper is active.
	if err != nil && a.d.RunUnit(ctx, "systemctl", "is-active", "--quiet", UninstallUnit+".service") == nil {
		slog.WarnContext(ctx, "the removal of Paddock is already running; adopting it", "command_id", p.CommandID, "error", err)
		err = nil
	}
	if err == nil {
		at := a.d.Now().UTC()
		p.LaunchedAt = &at
		a.saveState()
		slog.InfoContext(ctx, "removal of Paddock started", "command_id", p.CommandID, "unit", UninstallUnit)
		return
	}
	a.uninstallHelperFailed(ctx, err)
}

// reapStoppedUninstall reports a launched removal that stopped before removing anything as helper_failed: the helper
// deletes its plan only then or once the removal is done, and after a removal no agent runs (M17 amendment u point 2).
// A running helper is active, so a plan it is about to remove is no reason to report.
func (a *Agent) reapStoppedUninstall(ctx context.Context) {
	if _, err := os.Stat(a.d.Layout.UninstallPlan()); !errors.Is(err, os.ErrNotExist) {
		return
	}
	if a.d.RunUnit(ctx, "systemctl", "is-active", "--quiet", UninstallUnit+".service") == nil || ctx.Err() != nil {
		return
	}
	a.uninstallHelperFailed(ctx, errors.New("the removal stopped before removing anything: its plan is gone and its unit is inactive"))
}

// uninstallHelperFailed reports a removal that did not start or stopped before removing anything as agent.uninstalled
// with outcome helper_failed, removes its preparation, clears the mark and forgets that the command ran.
func (a *Agent) uninstallHelperFailed(ctx context.Context, err error) {
	p := a.st.PendingUninstall
	slog.ErrorContext(ctx, "starting the removal of Paddock failed", "command_id", p.CommandID, "error", err)
	a.event(protocol.EventAgentUninstalled, protocol.AgentUninstalled{CommandID: p.CommandID, Mode: p.Mode,
		Outcome: protocol.UninstallHelperFailed, LocalAdmin: uninstall.LocalAdminKept, TPM: uninstall.TPMNotRequested,
		Steps: map[string]string{}})
	a.removeUninstallPreparation(ctx)
	// An offboarded device gets the same command again at its next check-in and must run it then, which also retries
	// the self-lock deletion (M17 amendment v point 2); verification and expiry still apply to it.
	delete(a.st.ExecutedCommands, p.CommandID)
	a.st.PendingUninstall = nil
	a.saveState()
}

// stNoexec is ST_NOEXEC of statvfs(3), which package syscall does not define.
const stNoexec = 0x8

// noexec reports whether the file system holding dir is mounted noexec.
func noexec(dir string) (bool, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return false, err
	}
	return st.Flags&stNoexec != 0, nil
}

// helperExecutable fails when the binary copy cannot be executed where it lies: systemd-run then only reports
// "Permission denied", which names neither the mount nor the option.
func (a *Agent) helperExecutable() error {
	dir := filepath.Dir(a.d.Layout.UninstallBinary())
	off, err := a.d.NoExec(dir)
	if err != nil {
		return fmt.Errorf("check the mount options of %s: %w", dir, err)
	}
	if off {
		return fmt.Errorf("%s is on a file system mounted noexec; the removal helper cannot run from it", dir)
	}
	return nil
}

// uninstallHold names what holds back the removal, "" when nothing does: an agent update waiting for the supervisor or
// in its A/B trial (agentUpdateRuns, shared with rebootBlocked), or a supervisor upgrade (see supervisorUpgradeHolds;
// the removal must not wait longer than the 30 minutes of the ADR 0037 amendment). The probation normally ends by
// itself, with a pass or the supervisor's rollback, also offline; after a failed rollback (RollbackPending) it stays
// until the supervisor's retried flip succeeds. That hold is unbounded by design: removing Paddock under an agent the
// supervisor is still switching away from is the unsafe direction, waiting is the safe one.
func (a *Agent) uninstallHold(ctx context.Context, commandID string) string {
	hold := ""
	holds, err := a.supervisorUpgradeHolds()
	switch {
	case a.agentUpdateRuns():
		hold = release.ReasonAgentUpdate
	case holds:
		hold = release.ReasonSupervisorUpgrade
	case err != nil:
		slog.WarnContext(ctx, "unreadable supervisor upgrade marker is stale; starting the removal of Paddock",
			"command_id", commandID, "error", err)
	}
	// The released removal is retried every 10 s; the wait is logged once per change, not on every tick.
	if hold != "" && hold != a.uninstallWait {
		slog.InfoContext(ctx, "removal of Paddock waits", "command_id", commandID, "reason", hold, "error", err)
	}
	a.uninstallWait = hold
	return hold
}
