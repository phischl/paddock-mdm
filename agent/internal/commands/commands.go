// Package commands executes device commands (architecture §11.4, plan M4a decision 3): it verifies each envelope
// with the command keys of the applied bundle, the device, the organization and the lifetime, executes a command at
// most once (the IDs are kept 60 days) and returns the results to report. A command whose type has no handler fails
// with reason unsupported_type.
package commands

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"time"

	"github.com/phischl/paddock-mdm/pkg/bundle"
	"github.com/phischl/paddock-mdm/pkg/command"
	"github.com/phischl/paddock-mdm/pkg/protocol"
)

// Retention is how long executed command IDs are kept (architecture §11.4).
const Retention = 60 * 24 * time.Hour

// Handler executes one verified command and returns its status (protocol.CommandSucceeded or CommandFailed) and a
// result object without secrets. Deferred ("") means the handler reports the result itself later, e.g. after a
// rotation that waits for the server.
type Handler func(ctx context.Context, c *command.Command) (status string, result map[string]any)

// Deferred is the status of a handler that reports its result later.
const Deferred = ""

// Result is the result of one executed command.
type Result struct {
	CommandID string
	Status    string
	Result    json.RawMessage
	// Type is the verified command's type, so the agent can decide which refused commands it may run again.
	Type string
}

// Executor verifies and executes commands.
type Executor struct {
	handlers map[string]Handler
	now      func() time.Time
}

// New creates an executor with the handlers by command type.
func New(handlers map[string]Handler, now func() time.Time) *Executor {
	return &Executor{handlers: handlers, now: now}
}

// ErrNoKeys means the applied bundle carries no command keys, so no command can be verified.
var ErrNoKeys = errors.New("commands: the applied bundle has no command keys")

// Run verifies the envelopes with the keys of the applied bundle and executes every command that was not executed
// before. executed is the record of executed command IDs; it is updated through mark before a handler runs, so a
// crash during execution never leads to a second execution. Entries older than Retention are pruned. Envelopes that
// fail verification are logged and skipped.
func (e *Executor) Run(ctx context.Context, envelopes []json.RawMessage, keys *bundle.Keys, deviceID, orgID string,
	executed map[string]time.Time, mark func() error) ([]Result, error) {
	now := e.now()
	for id, at := range executed {
		if now.Sub(at) > Retention {
			delete(executed, id)
		}
	}
	if len(envelopes) == 0 {
		return nil, nil
	}
	if keys == nil || len(keys.CommandSigning) == 0 {
		return nil, ErrNoKeys
	}
	trust, err := command.TrustFromKeys(keys.CommandSigning)
	if err != nil {
		return nil, err
	}
	var results []Result
	for _, env := range envelopes {
		c, err := command.Verify(env, trust, deviceID, orgID, now)
		if err != nil {
			slog.WarnContext(ctx, "command rejected", "error", err)
			continue
		}
		if _, done := executed[c.CommandID]; done {
			continue
		}
		executed[c.CommandID] = now
		if err := mark(); err != nil {
			delete(executed, c.CommandID)
			return results, err
		}
		if r, ok := e.execute(ctx, c); ok {
			results = append(results, r)
		}
	}
	return results, nil
}

// Release-file refusals besides the verification errors of command.Verify.
var (
	ErrNotUninstall = errors.New("commands: the release file does not carry an uninstall command")
	ErrExecuted     = errors.New("commands: the command was executed before")
)

// RunRelease verifies the envelope of a release file exactly as Run verifies a delivered one (plan M20 decision 38),
// refuses a command of another type than uninstall and one executed before, and executes it through the uninstall
// handler under the same at-most-once record. It returns the verification error, ErrNoKeys, ErrNotUninstall,
// ErrExecuted or the error of mark; a command the handler refused is a Result with status failed. A delivered copy of
// the same command is skipped by Run afterwards, so both paths are one execution.
func (e *Executor) RunRelease(ctx context.Context, envelope []byte, keys *bundle.Keys, deviceID, orgID string,
	executed map[string]time.Time, mark func() error) (Result, error) {
	c, err := e.VerifyRelease(envelope, keys, deviceID, orgID)
	if err != nil {
		return Result{}, err
	}
	now := e.now()
	if _, done := executed[c.CommandID]; done {
		return Result{}, ErrExecuted
	}
	executed[c.CommandID] = now
	if err := mark(); err != nil {
		delete(executed, c.CommandID)
		return Result{}, err
	}
	r, ok := e.execute(ctx, c)
	if !ok {
		return Result{}, errors.New("commands: the uninstall handler deferred its result")
	}
	return r, nil
}

// VerifyRelease is the verification of RunRelease without the execution: the envelope verified with the command keys
// of the applied bundle as Run does it, and a command of another type than uninstall refused (ErrNotUninstall).
func (e *Executor) VerifyRelease(envelope []byte, keys *bundle.Keys, deviceID, orgID string) (*command.Command, error) {
	if keys == nil || len(keys.CommandSigning) == 0 {
		return nil, ErrNoKeys
	}
	trust, err := command.TrustFromKeys(keys.CommandSigning)
	if err != nil {
		return nil, err
	}
	c, err := command.Verify(envelope, trust, deviceID, orgID, e.now())
	if err != nil {
		return nil, err
	}
	if c.Type != command.TypeUninstall {
		return nil, ErrNotUninstall
	}
	return c, nil
}

func (e *Executor) execute(ctx context.Context, c *command.Command) (Result, bool) {
	status, result := protocol.CommandFailed, map[string]any{"reason": "unsupported_type"}
	if h, ok := e.handlers[c.Type]; ok {
		status, result = h(ctx, c)
	}
	slog.InfoContext(ctx, "command executed", "command_id", c.CommandID, "type", c.Type, "status", status)
	if status == Deferred {
		return Result{}, false
	}
	return Result{CommandID: c.CommandID, Status: status, Result: Encode(result), Type: c.Type}, true
}

// Encode returns a result object as JSON ({} for nil).
func Encode(result map[string]any) json.RawMessage {
	raw, err := json.Marshal(result)
	if err != nil || result == nil {
		return json.RawMessage(`{}`)
	}
	return raw
}
