package agent

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/phischl/paddock-mdm/agent/internal/client"
	"github.com/phischl/paddock-mdm/agent/internal/state"
	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/pkg/protocol"
)

// handleCommands executes the commands of a check-in with the command keys of the applied bundle (plan M4a
// decision 3) and keeps their results until the server accepted them.
func (a *Agent) handleCommands(ctx context.Context, envelopes []json.RawMessage) {
	envelopes = a.handRevocations(ctx, envelopes)
	if a.st.ExecutedCommands == nil {
		a.st.ExecutedCommands = map[string]time.Time{}
	}
	var keys *bundle.Keys
	if a.current != nil {
		keys = a.current.Keys
	}
	results, err := a.d.Commands.Run(ctx, envelopes, keys, a.st.DeviceID, a.d.Config.OrganizationID, a.st.ExecutedCommands,
		func() error { return state.Save(a.d.Layout.State(), a.st) })
	if err != nil {
		slog.WarnContext(ctx, "commands not executed", "error", err)
	}
	for _, r := range results {
		a.st.CommandResults = append(a.st.CommandResults, state.CommandResult{CommandID: r.CommandID, Status: r.Status, Result: r.Result})
	}
	if len(results) > 0 {
		a.saveState()
	}
}

// postResults reports the kept command results in order. A result the server refuses as unknown (404, e.g. the
// command expired meanwhile) or conflicting (409) is dropped; any other failure is retried at the next check-in. The
// result of a pending uninstall marks it reported when accepted and withdraws it when refused: a refusal means the
// command was cancelled or expired, so the removal must not start.
func (a *Agent) postResults(ctx context.Context) {
	for len(a.st.CommandResults) > 0 {
		r := a.st.CommandResults[0]
		err := a.d.Client.CommandResult(ctx, a.st.DeviceID, a.st.Seq, r.CommandID, protocol.CommandResult{Status: r.Status, Result: r.Result})
		var apiErr *client.APIError
		pending := a.st.PendingUninstall
		if pending != nil && pending.CommandID != r.CommandID {
			pending = nil
		}
		switch {
		case err == nil:
			if pending != nil {
				pending.Reported = true
			}
		case errors.As(err, &apiErr) && (apiErr.Status == http.StatusNotFound || apiErr.Status == http.StatusConflict):
			slog.WarnContext(ctx, "command result refused; dropped", "command_id", r.CommandID, "error", err)
			// A removal released by file may have started before its result reached the server; it is not undone.
			if pending != nil && pending.LaunchedAt == nil {
				a.withdrawUninstall(ctx)
			}
		default:
			slog.WarnContext(ctx, "sending command result failed; retrying at the next check-in", "command_id", r.CommandID, "error", err)
			return
		}
		a.st.CommandResults = a.st.CommandResults[1:]
		a.saveState()
	}
}
