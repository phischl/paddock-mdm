package agent

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"time"

	"github.com/phischl/paddock-mdm/agent/internal/commands"
	"github.com/phischl/paddock-mdm/agent/internal/release"
	"github.com/phischl/paddock-mdm/agent/internal/state"
	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/pkg/command"
	"github.com/phischl/paddock-mdm/pkg/protocol"
)

// The checks of a release file in the order they run; a refusal names the first one that failed.
const (
	checkSignature = "signature"
	checkPayload   = "payload"
	checkDevice    = "device and organization"
	checkLifetime  = "lifetime"
	checkType      = "uninstall command"
	checkExecuted  = "not executed before"
	checkAccepted  = "uninstall accepted"
	checkStarted   = "removal started"
)

var releaseChecks = []string{checkSignature, checkPayload, checkDevice, checkLifetime, checkType, checkExecuted,
	checkAccepted, checkStarted}

// handleReleaseRequest answers `paddockd unenroll --release` (plan M20 decision 38): the agent claims the request,
// answers running, runs the release and answers with the outcome.
func (a *Agent) handleReleaseRequest(ctx context.Context) {
	req, err := release.Claim(a.d.Layout, a.d.Now())
	if err != nil {
		slog.WarnContext(ctx, "release request not handled", "error", err)
		return
	}
	if req == nil {
		return
	}
	if err := release.Answer(a.d.Layout, release.Response{Nonce: req.Nonce, State: release.StateRunning}); err != nil {
		slog.ErrorContext(ctx, "answering the release request failed", "error", err)
	}
	resp := a.release(ctx, req.Envelope)
	resp.Nonce, resp.State = req.Nonce, release.StateDone
	slog.InfoContext(ctx, "release file handled", "command_id", resp.CommandID, "started", resp.Started,
		"deferred", resp.Deferred, "hold", resp.Hold, "failed", resp.Failed, "reason", resp.Reason)
	if err := release.Answer(a.d.Layout, resp); err != nil {
		slog.ErrorContext(ctx, "answering the release request failed", "error", err)
	}
}

// release verifies the release file's envelope with the command keys of the applied bundle through the check-in's
// executor and hands an uninstall command to the same path as a delivered one (uninstallCommand, launchUninstall).
// The result is kept like a delivered command's and reported while the server is reachable: a refusal of the result
// (cancelled or expired on the server) withdraws the removal as online; an unreachable server does not hold it up.
// Whenever a removal is pending on the device, the answer reports its state (pendingState) whatever this file is: an
// expired, badly signed or other file must never read as "nothing was removed" while a removal is pending or running
// (reviews 2 and 3). Such a file is not used, which Failed and Reason name. Only one case uses the file: the same
// command, accepted but neither released nor started (the agent stopped before the release was saved, or the command
// was delivered online while the server is unreachable), which is adopted and released. When the removal cannot start
// yet (agent or supervisor update, start pending) the answer is deferred, never a refusal: the released removal starts
// from the session tick (launchReleased) without the server.
func (a *Agent) release(ctx context.Context, envelope []byte) release.Response {
	refuse := func(failed, reason string) release.Response {
		resp := release.Response{Failed: failed, Reason: reason}
		for _, c := range releaseChecks {
			if c == failed {
				break
			}
			resp.Checks = append(resp.Checks, c)
		}
		return resp
	}
	if a.st.Status != state.StatusActive {
		return refuse(checkDevice, release.ReasonNotActive)
	}
	var keys *bundle.Keys
	if a.current != nil {
		keys = a.current.Keys
	}
	if p := a.st.PendingUninstall; p != nil && p.LaunchedAt != nil {
		// A launched helper that stopped before removing anything is reaped here, not only on the next tick, so the
		// answer never says "started" for a helper that no longer runs (review 4 finding 2).
		a.launchUninstall(ctx)
	}
	if p := a.st.PendingUninstall; p != nil {
		c, err := a.d.Commands.VerifyRelease(envelope, keys, a.st.DeviceID, a.d.Config.OrganizationID)
		resp := release.Response{Checks: releaseChecks}
		switch {
		case err != nil:
			slog.WarnContext(ctx, "release file refused", "error", err)
			resp = refuse(releaseFailure(err))
		case c.CommandID != p.CommandID:
			resp = refuse(checkExecuted, release.ReasonUninstallPending)
		}
		if resp.Failed != "" || p.Released || p.LaunchedAt != nil {
			return a.pendingState(ctx, resp)
		}
		slog.InfoContext(ctx, "release file adopts the accepted removal", "command_id", p.CommandID)
		if !slices.ContainsFunc(a.st.CommandResults, func(r state.CommandResult) bool { return r.CommandID == p.CommandID }) && !p.Reported {
			a.st.CommandResults = append(a.st.CommandResults, state.CommandResult{CommandID: p.CommandID, Status: protocol.CommandSucceeded,
				Result: commands.Encode(map[string]any{"accepted": true})})
		}
	} else {
		if a.st.ExecutedCommands == nil {
			a.st.ExecutedCommands = map[string]time.Time{}
		}
		res, err := a.d.Commands.RunRelease(ctx, envelope, keys, a.st.DeviceID, a.d.Config.OrganizationID, a.st.ExecutedCommands,
			func() error { return state.Save(a.d.Layout.State(), a.st) })
		if err != nil {
			slog.WarnContext(ctx, "release file refused", "error", err)
			return refuse(releaseFailure(err))
		}
		a.st.CommandResults = append(a.st.CommandResults, state.CommandResult{CommandID: res.CommandID, Status: res.Status, Result: res.Result})
		a.saveState()
		if res.Status != protocol.CommandSucceeded || a.st.PendingUninstall == nil {
			var r command.UninstallAccepted
			_ = json.Unmarshal(res.Result, &r)
			return refuse(checkAccepted, r.Reason)
		}
	}
	a.st.PendingUninstall.Released = true
	a.saveState()
	post, cancel := context.WithTimeout(ctx, release.PostTimeout)
	a.postResults(post)
	cancel()
	if a.st.PendingUninstall == nil {
		return refuse(checkAccepted, release.ReasonWithdrawn)
	}
	a.launchUninstall(ctx)
	if a.st.PendingUninstall == nil {
		return refuse(checkStarted, release.ReasonNotStarted)
	}
	return a.pendingState(ctx, release.Response{Checks: releaseChecks})
}

// pendingState is the one decision on the removal pending on the device, completing resp: started once launched;
// accepted but neither released by a file nor confirmed by the server, waiting for that (AwaitsServer); otherwise
// deferred with what it waits for, Online telling whether it came online (it then starts after the next check-in)
// or from a file (it starts from the session tick). Without a removal pending (it failed to start) resp is returned
// unchanged.
func (a *Agent) pendingState(ctx context.Context, resp release.Response) release.Response {
	p := a.st.PendingUninstall
	if p == nil {
		return resp
	}
	resp.CommandID, resp.Mode = p.CommandID, p.Mode
	switch {
	case p.LaunchedAt != nil:
		resp.Started = true
		return resp
	case !p.Released && !p.Reported:
		resp.AwaitsServer = true
		return resp
	}
	resp.Deferred, resp.Online = true, !p.Released
	resp.Hold = a.uninstallHold(ctx, p.CommandID)
	if resp.Hold == "" {
		resp.Hold = release.ReasonStartDeferred
	}
	if resp.Failed == "" {
		resp.Checks = releaseChecks[:len(releaseChecks)-1]
	}
	return resp
}

// launchReleased starts a removal released by file that could not start when it was handed over (plan M20 decision
// 38, review 1 finding 2); it runs on the session tick, so an offline device completes it without a check-in.
func (a *Agent) launchReleased(ctx context.Context) {
	if p := a.st.PendingUninstall; p != nil && p.Released {
		a.launchUninstall(ctx)
	}
}

// releaseFailure maps a refusal of commands.Executor.RunRelease to the failed check and its reason.
func releaseFailure(err error) (failed, reason string) {
	switch {
	case errors.Is(err, commands.ErrNoKeys):
		return checkSignature, release.ReasonNoKeys
	case errors.Is(err, command.ErrSignature):
		return checkSignature, release.ReasonSignature
	case errors.Is(err, command.ErrMalformed):
		return checkPayload, release.ReasonMalformed
	case errors.Is(err, command.ErrWrongDevice):
		return checkDevice, release.ReasonWrongDevice
	case errors.Is(err, command.ErrNotYetValid):
		return checkLifetime, release.ReasonNotYetValid
	case errors.Is(err, command.ErrExpired):
		return checkLifetime, release.ReasonExpired
	case errors.Is(err, commands.ErrNotUninstall):
		return checkType, release.ReasonWrongType
	case errors.Is(err, commands.ErrExecuted):
		return checkExecuted, release.ReasonExecuted
	default:
		return checkExecuted, release.ReasonInternal
	}
}
