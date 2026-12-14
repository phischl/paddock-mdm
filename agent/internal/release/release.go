// Package release hands an offline release file from `paddockd unenroll --release` to the running agent (plan M20
// decision 38, ADR 0059 decision 3). The agent is the only writer of its state and its spool, so the subcommand only
// writes the signed envelope as a request and waits for the agent's answer; the agent verifies and executes it like a
// delivered uninstall command. Request and response are data files below /var/lib/paddock (0600); a request is
// claimed by renaming it, so that the agent and a subcommand that gives up can never both act on it (the pattern of
// `paddockd encrypt-abort`).
package release

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/phischl/paddock-mdm/agent/internal/fsutil"
	"github.com/phischl/paddock-mdm/agent/internal/paths"
)

const (
	// Pickup is how long the subcommand waits for an agent to claim its request (the agent looks every 10 seconds).
	Pickup = 60 * time.Second
	// Wait bounds the whole wait: the agent tries to report the result for up to PostTimeout before it starts the
	// removal.
	Wait = 5 * time.Minute
	// PostTimeout bounds the agent's attempt to report the command result before the removal starts.
	PostTimeout = 30 * time.Second
	// Stale is the age at which the agent ignores and removes a request.
	Stale = 10 * time.Minute
	poll  = time.Second
)

// States of a Response.
const (
	StateRunning = "running"
	StateDone    = "done"
)

// Reasons of a refused release besides the uninstall refusals of the command result (invalid_params,
// revocation_pending, conversion_pending, helper_failed).
const (
	ReasonSignature        = "signature"           // not signed by a key of the applied bundle, or tampered
	ReasonMalformed        = "malformed"           // not a command payload
	ReasonWrongDevice      = "wrong_device"        // for another device or organization
	ReasonNotYetValid      = "not_yet_valid"       // issued in the future
	ReasonExpired          = "expired"             // past its lifetime
	ReasonWrongType        = "wrong_type"          // not an uninstall command
	ReasonExecuted         = "executed"            // this command ran on the device before
	ReasonNoKeys           = "no_keys"             // the applied bundle has no command keys
	ReasonNotActive        = "not_active"          // the device is not enrolled and active
	ReasonUninstallPending = "uninstall_pending"   // another removal is already accepted
	ReasonWithdrawn        = "withdrawn"           // the server refused the result: the request was cancelled
	ReasonInternal         = "internal_error"      // the agent could not record the execution
	ReasonNotStarted       = "removal_not_started" // the removal could not be started and was given up
)

// Holds of a deferred release: the removal is accepted and starts on its own once the cause has passed, also while
// the server cannot be reached.
const (
	ReasonSupervisorUpgrade = "supervisor_upgrade_running" // a supervisor upgrade must end first
	ReasonAgentUpdate       = "agent_update_running"       // a new agent version must pass or end its trial first
	ReasonStartDeferred     = "start_deferred"             // the start is pending or was interrupted; the agent retries every 10 seconds
)

// Request is /var/lib/paddock/release.request.
type Request struct {
	Nonce       string    `json:"nonce"`
	Envelope    []byte    `json:"envelope"`
	RequestedAt time.Time `json:"requested_at"`
}

// Response is /var/lib/paddock/release.response: running once the agent claimed the request, done with the outcome.
// Checks are the checks that passed, in order; Failed and Reason name the check that refused the file. Started and
// Deferred describe the removal pending on the device (CommandID, Mode), also when this file was refused because a
// removal was accepted earlier: Deferred means it is accepted and starts later, Hold says what it waits for.
type Response struct {
	Nonce    string `json:"nonce"`
	State    string `json:"state"`
	Started  bool   `json:"started"`
	Deferred bool   `json:"deferred,omitempty"`
	Hold     string `json:"hold,omitempty"`
	// AwaitsServer marks a removal accepted earlier, neither released by a file nor confirmed by the server yet.
	AwaitsServer bool `json:"awaits_server,omitempty"`
	// Online marks a deferred removal that came online and was confirmed by the server, not released by a file.
	Online    bool     `json:"online,omitempty"`
	CommandID string   `json:"command_id,omitempty"`
	Mode      string   `json:"mode,omitempty"`
	Checks    []string `json:"checks,omitempty"`
	Failed    string   `json:"failed,omitempty"`
	Reason    string   `json:"reason,omitempty"`
}

// ErrNoAgent is returned when no agent claimed the request within Pickup; the request is withdrawn.
var ErrNoAgent = errors.New("no running Paddock agent picked up the release file")

// ErrBusy is returned when another `paddockd unenroll --release` is running; nothing was handed over.
var ErrBusy = errors.New("another paddockd unenroll --release is running")

// ErrOutcomeUnknown is returned when the wait ended after the agent may have claimed the request.
var ErrOutcomeUnknown = errors.New("the Paddock agent took the release file; whether the removal started is unknown")

const (
	claimSuffix    = ".claimed"
	withdrawSuffix = ".withdrawn"
	stagedSuffix   = ".staged"
)

// Hand writes the envelope as a request for the running agent and waits for its answer. Runs are serialised by an
// exclusive lock (ErrBusy for a second one), so one run never replaces or withdraws another's request. It withdraws
// the request and returns ErrNoAgent when no agent claims it within Pickup or ctx ends first; once the request may
// have been claimed, a wait that ends returns ErrOutcomeUnknown.
func Hand(ctx context.Context, l paths.Layout, envelope []byte, now func() time.Time,
	sleep func(ctx context.Context, d time.Duration) error) (Response, error) {
	return hand(ctx, l, envelope, now, sleep, fileOps{rename: os.Rename, syncDir: fsutil.SyncDir})
}

// fileOps are the file system steps of placing the request, replaced in tests to inject faults.
type fileOps struct {
	rename  func(from, to string) error
	syncDir func(dir string) error
}

func hand(ctx context.Context, l paths.Layout, envelope []byte, now func() time.Time,
	sleep func(ctx context.Context, d time.Duration) error, ops fileOps) (Response, error) {
	unlock, err := lock(l)
	if err != nil {
		return Response{}, err
	}
	defer unlock()
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return Response{}, err
	}
	req := Request{Nonce: hex.EncodeToString(raw[:]), Envelope: envelope, RequestedAt: now().UTC()}
	data, err := json.Marshal(req)
	if err != nil {
		return Response{}, err
	}
	if err := place(l, req.Nonce, data, ops); err != nil {
		return Response{}, err
	}
	start, claimed := now(), false
	for {
		if resp, ok := readResponse(l, req.Nonce); ok {
			claimed = true
			if resp.State == StateDone {
				_ = os.Remove(l.ReleaseResponse())
				return resp, nil
			}
		}
		elapsed := now().Sub(start)
		if !claimed && elapsed >= Pickup {
			if withdraw(l, req.Nonce) {
				return Response{}, ErrNoAgent
			}
			claimed = true
		}
		if elapsed >= Wait {
			return Response{}, ErrOutcomeUnknown
		}
		if err := sleep(ctx, poll); err != nil {
			if !claimed && withdraw(l, req.Nonce) {
				return Response{}, fmt.Errorf("%w: %w", ErrNoAgent, err)
			}
			return Response{}, fmt.Errorf("%w: %w", ErrOutcomeUnknown, err)
		}
	}
}

// place puts the request where the agent looks for it. It is written under a name the agent ignores first, so a failed
// write never reaches the agent; only the rename places it. A failure after the rename (the directory sync) leaves the
// request in place, where the agent may take it: it is withdrawn and the withdrawal synced, and only then is it
// reported as not handed over; otherwise the outcome is unknown (review 6 finding 1).
func place(l paths.Layout, nonce string, data []byte, ops fileOps) error {
	staged := l.ReleaseRequest() + stagedSuffix
	if err := fsutil.WriteFile(staged, data, 0o600, 0o700); err != nil {
		_ = os.Remove(staged)
		return fmt.Errorf("write release request: %w", err)
	}
	if err := ops.rename(staged, l.ReleaseRequest()); err != nil {
		cause := fmt.Errorf("place release request: %w", err)
		// The staged file still holding our content proves the rename did not happen. Anything else may mean it took
		// effect despite the error and the agent already claimed the request (the claim leaves no trace), so the
		// outcome is unknown unless the request is still there and can be withdrawn.
		if kept, readErr := os.ReadFile(staged); readErr == nil && bytes.Equal(kept, data) { //nolint:gosec // the request path of the agent layout
			if _, statErr := os.Lstat(l.ReleaseRequest()); errors.Is(statErr, os.ErrNotExist) {
				_ = os.Remove(staged)
				return cause
			}
		}
		_ = os.Remove(staged)
		return takeBack(l, nonce, ops, cause)
	}
	err := ops.syncDir(filepath.Dir(l.ReleaseRequest()))
	if err == nil {
		return nil
	}
	return takeBack(l, nonce, ops, err)
}

// takeBack withdraws a request that may be in place after cause and syncs the withdrawal; only a confirmed withdrawal
// is reported as not handed over, anything else as unknown.
func takeBack(l paths.Layout, nonce string, ops fileOps, cause error) error {
	if withdraw(l, nonce) && ops.syncDir(filepath.Dir(l.ReleaseRequest())) == nil {
		return fmt.Errorf("%w (withdrawn)", cause)
	}
	return fmt.Errorf("%w: %w", ErrOutcomeUnknown, cause)
}

// withdraw takes back the unclaimed request with nonce; false when the agent claimed it first (the rename is the
// arbiter). A request with another nonce that was moved aside is put back.
func withdraw(l paths.Layout, nonce string) bool {
	withdrawn := l.ReleaseRequest() + withdrawSuffix
	if err := os.Rename(l.ReleaseRequest(), withdrawn); err != nil {
		return false
	}
	raw, err := os.ReadFile(withdrawn) //nolint:gosec // the request path of the agent layout
	var req Request
	if err == nil && json.Unmarshal(raw, &req) == nil && req.Nonce != nonce {
		_ = os.Rename(withdrawn, l.ReleaseRequest())
		return false
	}
	_ = os.Remove(withdrawn)
	return true
}

// lock takes the exclusive hand-off lock without waiting.
func lock(l paths.Layout) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(l.ReleaseLock()), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(l.ReleaseLock(), os.O_CREATE|os.O_RDWR, 0o600) //nolint:gosec // the lock path of the agent layout
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil { //nolint:gosec // a file descriptor fits an int
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrBusy
		}
		return nil, err
	}
	return func() { _ = f.Close() }, nil
}

func readResponse(l paths.Layout, nonce string) (Response, bool) {
	raw, err := os.ReadFile(l.ReleaseResponse())
	if err != nil {
		return Response{}, false
	}
	var resp Response
	if json.Unmarshal(raw, &resp) != nil || resp.Nonce != nonce {
		return Response{}, false
	}
	return resp, true
}

// Claim claims the pending request for the agent; nil without one. A request older than Stale or unreadable is
// removed and returned as an error.
func Claim(l paths.Layout, now time.Time) (*Request, error) {
	claimed := l.ReleaseRequest() + claimSuffix
	if err := os.Rename(l.ReleaseRequest(), claimed); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(claimed) //nolint:gosec // the request path of the agent layout
	_ = os.Remove(claimed)
	if err != nil {
		return nil, err
	}
	var req Request
	if err := json.Unmarshal(raw, &req); err != nil || req.Nonce == "" {
		return nil, errors.New("unreadable release request ignored")
	}
	if now.Sub(req.RequestedAt) > Stale {
		return nil, errors.New("stale release request ignored")
	}
	return &req, nil
}

// Answer writes the agent's answer to a claimed request.
func Answer(l paths.Layout, resp Response) error {
	data, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	return fsutil.WriteFile(l.ReleaseResponse(), data, 0o600, 0o700)
}
