// Package app holds the use cases. Every privileged action runs through ActionRunner, which records exactly one
// audit event per attempt — success, failure or denial (architecture §14.3, plan M0 §6.5).
package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/phischl/paddock-mdm/server/internal/adapters/postgres/pgstore"
	"github.com/phischl/paddock-mdm/server/internal/domain/audit"
	"github.com/phischl/paddock-mdm/server/internal/domain/devicecommand"
	"github.com/phischl/paddock-mdm/server/internal/domain/revocation"
	"github.com/phischl/paddock-mdm/server/internal/domain/statechange"
	"github.com/phischl/paddock-mdm/server/internal/platform/db"
	"github.com/phischl/paddock-mdm/server/internal/platform/op"
	"github.com/phischl/paddock-mdm/server/internal/principal"
	"github.com/phischl/paddock-mdm/server/internal/problem"
)

// ErrForbidden is returned when the principal's role is not allowed; the attempt is recorded as denied.
var ErrForbidden = problem.Forbidden

// Scope selects the database role of an action.
type Scope int

const (
	ScopeOrg      Scope = iota // OrgPool.InOrg
	ScopePlatform              // PlatformPool.InPlatform, or the transactions of WithPlatformScope
)

// ActionSpec describes one privileged action.
type ActionSpec struct {
	Code         audit.Code
	AllowedRoles []principal.Role // empty = any authenticated admin
	Target       *audit.Target    // MAY be completed by the callback via rec.SetTarget
	Params       map[string]any   // MUST NOT contain secrets
	// Actor overrides the actor derived from the principal (rejected logins record an anonymous actor).
	Actor *audit.Actor
	// RequiresStepUp refuses the action (denied, step_up_required) unless the administrator completed a step-up
	// within StepUpValidity (plan M4a decision 7).
	RequiresStepUp bool
	// CorrelationID replaces the request ID of ctx; events aggregated outside a request (the IP allow list denials
	// of one window, plan M7a decision 20) share one.
	CorrelationID string
	// organization records a ScopePlatform action in this organization's log from the start, its denial included
	// (RunExternalInPendingDeletion).
	organization uuid.UUID
}

// StepUpValidity is how long a step-up authentication satisfies RequiresStepUp (plan M4a decision 6).
const StepUpValidity = 300 * time.Second

// Recorder lets the use case complete the audit event.
type Recorder interface {
	SetTarget(t audit.Target)
	SetParam(key string, value any)
	SetOrganization(id uuid.UUID) // platform actions only, e.g. organization.created
	// StateChanged queues a state change for the compiler; it is written to the outbox in the same transaction,
	// only when the action succeeds (plan M2a §6.4). In RunExternal, changes queued by prepare are written with the
	// started action (before the external call), changes queued by finalize only on success.
	StateChanged(scope string, id uuid.UUID)
	// PriorityStateChanged is StateChanged on the compiler's priority lane (user lock and unlock, login suspension,
	// architecture §9.5).
	PriorityStateChanged(scope string, id uuid.UUID)
	// ForcedStateChanged is StateChanged for a recompile that publishes a new bundle version even for devices whose
	// content did not change (paddock-server admin recompile --all, plan M6c decision 19).
	ForcedStateChanged(scope string, id uuid.UUID)
	// CommandIssued queues the command.issued message of a device command inserted by the action; like a state
	// change it is written to the outbox only when the action succeeds (plan M4a decision 2).
	CommandIssued(id uuid.UUID)
	// RevocationApproved queues the revocation.approved message of an approved revocation request for the
	// revocation-issuer; like a state change it is written to the outbox only when the action succeeds (plan M4c
	// decision 7).
	RevocationApproved(id uuid.UUID)
	// RequireStepUp is RequiresStepUp for actions that need a step-up only for some inputs (e.g. assigning a full
	// profile): it returns problem.StepUpRequired, recorded as denied, unless the step-up is fresh.
	RequireStepUp() error
	// ActionID is the ID of the action, which is also the event ID of its audit event, e.g. for a finding that names
	// the event that opened it (plan M9 decision 31).
	ActionID() uuid.UUID
}

// CorrelationIDFunc extracts the request ID from ctx (set by the httpx middleware).
type CorrelationIDFunc func(ctx context.Context) string

// ActionRunner records privileged actions.
type ActionRunner struct {
	org           *db.OrgPool
	platform      *db.PlatformPool
	correlationID CorrelationIDFunc
	now           func() time.Time
	// externalDelay is the development-only test hook PADDOCK_TEST_EXTERNAL_DELAY (plan M0 §8, A3).
	externalDelay time.Duration
	stepUpWindow  time.Duration
	// platformTx replaces platform.InPlatform for ScopePlatform (WithPlatformScope).
	platformTx func(ctx context.Context, fn func(ctx context.Context, q *pgstore.Queries) error) error
	// pendingOrg is the organization of RunExternalInPendingDeletion, whose refusal for a deleting organization is
	// recorded as organization.inactive_denied.
	pendingOrg uuid.UUID
}

// RunnerOption configures an ActionRunner.
type RunnerOption func(*ActionRunner)

// WithExternalDelay delays every external call (development-only test hook; callers must check PADDOCK_ENV).
func WithExternalDelay(d time.Duration) RunnerOption {
	return func(r *ActionRunner) { r.externalDelay = d }
}

// WithStepUpWindow replaces StepUpValidity (development-only PADDOCK_STEPUP_WINDOW; callers must check
// PADDOCK_ENV).
func WithStepUpWindow(d time.Duration) RunnerOption {
	return func(r *ActionRunner) { r.stepUpWindow = d }
}

// StepUpWindow is how long a step-up satisfies RequiresStepUp.
func (r *ActionRunner) StepUpWindow() time.Duration { return r.stepUpWindow }

// WithPlatformScope makes ScopePlatform actions run in the transactions of tx instead of PlatformPool.InPlatform: the
// notifier records the events of platform destinations in the same transaction as their delivery state, which only its
// own role may write (db.NotifierPool.InPlatformScope, plan M9 amendment section E).
func WithPlatformScope(tx func(ctx context.Context, fn func(ctx context.Context, q *pgstore.Queries) error) error) RunnerOption {
	return func(r *ActionRunner) { r.platformTx = tx }
}

// WithClock replaces time.Now (tests).
func WithClock(now func() time.Time) RunnerOption { return func(r *ActionRunner) { r.now = now } }

// NewActionRunner creates a runner.
func NewActionRunner(org *db.OrgPool, platform *db.PlatformPool, correlationID CorrelationIDFunc, opts ...RunnerOption) *ActionRunner {
	r := &ActionRunner{org: org, platform: platform, correlationID: correlationID, now: time.Now, stepUpWindow: StepUpValidity}
	for _, o := range opts {
		o(r)
	}
	return r
}

type recorder struct {
	id         uuid.UUID
	code       audit.Code
	org        uuid.UUID
	actor      audit.Actor
	source     string
	target     *audit.Target
	params     map[string]any
	correlated string
	startedAt  time.Time
	changes    []statechange.Event
	commands   []uuid.UUID
	approved   []uuid.UUID
	stepUp     func() error
}

func (r *recorder) SetTarget(t audit.Target) { r.target = &t }

func (r *recorder) SetParam(key string, value any) {
	mustBeSafeParam(key)
	r.params[key] = value
}

func (r *recorder) SetOrganization(id uuid.UUID) { r.org = id }

func (r *recorder) StateChanged(scope string, id uuid.UUID) {
	r.changes = append(r.changes, statechange.Event{OrganizationID: r.org, Scope: scope, ID: id})
}

func (r *recorder) PriorityStateChanged(scope string, id uuid.UUID) {
	r.changes = append(r.changes, statechange.Event{OrganizationID: r.org, Scope: scope, ID: id, Priority: true})
}

func (r *recorder) ForcedStateChanged(scope string, id uuid.UUID) {
	r.changes = append(r.changes, statechange.Event{OrganizationID: r.org, Scope: scope, ID: id, Force: true})
}

func (r *recorder) CommandIssued(id uuid.UUID) { r.commands = append(r.commands, id) }

func (r *recorder) RevocationApproved(id uuid.UUID) { r.approved = append(r.approved, id) }

func (r *recorder) RequireStepUp() error { return r.stepUp() }

func (r *recorder) ActionID() uuid.UUID { return r.id }

var secretParamWords = []string{"password", "secret", "token"}

// countParams name a secret word but only count secrets: secrets of organization.recovery_exported (plan M17
// amendment b decision 25).
var countParams = map[string]bool{"secrets": true}

// mustBeSafeParam panics on parameter keys that look like secrets: audit events are immutable evidence and must
// never carry secrets. This is a programming error, caught by tests.
func mustBeSafeParam(key string) {
	k := strings.ToLower(key)
	if countParams[k] {
		return
	}
	for _, w := range secretParamWords {
		if strings.Contains(k, w) {
			panic(fmt.Sprintf("app: audit param %q looks like a secret", key))
		}
	}
}

func (r *ActionRunner) newRecorder(ctx context.Context, p principal.Principal, scope Scope, spec ActionSpec) *recorder {
	if !spec.Code.Registered() {
		panic(fmt.Sprintf("app: audit code %q is not in the registry", spec.Code))
	}
	params := make(map[string]any, len(spec.Params))
	for k, v := range spec.Params {
		mustBeSafeParam(k)
		params[k] = v
	}
	rec := &recorder{
		id:         uuid.Must(uuid.NewV7()),
		code:       spec.Code,
		params:     params,
		correlated: r.requestCorrelation(ctx),
		startedAt:  audit.Timestamp(r.now()),
	}
	if spec.CorrelationID != "" {
		rec.correlated = spec.CorrelationID
	}
	if rec.correlated == "" {
		rec.correlated = newCorrelationID()
	}
	if spec.Target != nil {
		t := *spec.Target
		rec.target = &t
	}
	nameChangeRequest(ctx, rec)
	if scope == ScopeOrg {
		rec.org = p.OrganizationID
	} else {
		rec.org = audit.PlatformOrganizationID
		if spec.organization != uuid.Nil {
			rec.org = spec.organization
		}
	}
	if spec.Actor != nil {
		rec.actor = *spec.Actor
	} else {
		rec.actor = actorOf(p)
	}
	rec.source = audit.SourceOf(rec.actor.Type, string(p.Channel))
	rec.stepUp = func() error {
		if err := r.checkStepUp(p); err != nil {
			return err
		}
		rec.actor.StepUp = true
		return nil
	}
	return rec
}

// correlationKey carries the correlation ID set by withCorrelation.
type correlationKey struct{}

// withCorrelation makes the actions run with the returned context record correlation instead of the request ID,
// unless their spec names its own: the existing use cases a user offboarding calls share its one correlation ID,
// also outside a request (plan M20 decision 24).
func withCorrelation(ctx context.Context, correlation string) context.Context {
	return context.WithValue(ctx, correlationKey{}, correlation)
}

// requestCorrelation is the correlation ID set by withCorrelation, else the request ID of ctx, "" outside a request.
func (r *ActionRunner) requestCorrelation(ctx context.Context) string {
	if c, ok := ctx.Value(correlationKey{}).(string); ok && c != "" {
		return c
	}
	if r.correlationID == nil {
		return ""
	}
	return r.correlationID(ctx)
}

// newCorrelationID is the correlation ID of an action without a request (a startup import, a worker round): the audit
// writer dead-letters an event without one, so the attempt would not be recorded at all (decisions-alpha9 item 69).
func newCorrelationID() string { return uuid.Must(uuid.NewV7()).String() }

// checkStepUp reports problem.StepUpRequired unless an administrator's step-up is at most the step-up window old.
// System principals never step up; an API token or an MCP session never can (ADR 0034 decision 3, ADR 0044 decision
// 6).
func (r *ActionRunner) checkStepUp(p principal.Principal) error {
	if p.Kind == principal.KindSystem {
		return nil
	}
	if p.APITokenID != uuid.Nil {
		return problem.StepUpRequired.WithDetail("this change needs an interactive administrator: API tokens cannot complete a step-up")
	}
	if p.Channel == principal.ChannelMCP {
		return problem.StepUpRequired.WithDetail("this change needs an interactive administrator in the portal: MCP sessions cannot complete a step-up")
	}
	age := r.now().Sub(p.StepUpAt)
	if p.StepUpAt.IsZero() || age > r.stepUpWindow || age < -time.Minute {
		return problem.StepUpRequired.WithDetail("this action needs a step-up authentication within the last 5 minutes")
	}
	return nil
}

// actorOf derives the audit actor. A request made with an API token is attributed to the token; its created_by leads
// to the administrator who created it (plan M6c decision 8).
func actorOf(p principal.Principal) audit.Actor {
	if p.APITokenID != uuid.Nil {
		return audit.Actor{Type: audit.ActorAPIToken, ID: p.APITokenID.String(), Display: p.APITokenName, IP: p.IP}
	}
	a := audit.Actor{Display: p.Display, IP: p.IP}
	switch p.Kind {
	case principal.KindAdmin:
		a.Type = audit.ActorAdmin
	case principal.KindPlatformAdmin:
		a.Type = audit.ActorPlatformAdmin
	default:
		a.Type = audit.ActorSystem
	}
	if p.ID != uuid.Nil {
		a.ID = p.ID.String()
	}
	if p.Channel == principal.ChannelMCP {
		a.Client = p.MCPClient
	}
	return a
}

// authorize checks the principal against the scope and the allowed roles, then the step-up of RequiresStepUp.
func (r *ActionRunner) authorize(p principal.Principal, scope Scope, spec ActionSpec, rec *recorder) error {
	if err := authorizeRole(p, scope, spec); err != nil {
		return err
	}
	if spec.RequiresStepUp {
		return rec.stepUp()
	}
	return nil
}

// authorizeRole checks the principal against the scope and the allowed roles.
func authorizeRole(p principal.Principal, scope Scope, spec ActionSpec) error {
	if scope == ScopeOrg && p.OrganizationID == uuid.Nil {
		return problem.NoOrganization
	}
	if scope == ScopePlatform && p.Kind != principal.KindPlatformAdmin && p.Kind != principal.KindSystem {
		return ErrForbidden
	}
	if len(spec.AllowedRoles) > 0 && p.Kind != principal.KindSystem && !slices.Contains(spec.AllowedRoles, p.Role) {
		return ErrForbidden
	}
	return nil
}

// OutcomeOf maps an error to the audit outcome and error code (plan M0 §6.5).
func OutcomeOf(err error) (audit.Outcome, string) {
	if err == nil {
		return audit.OutcomeSuccess, ""
	}
	p := problem.From(err)
	if errors.Is(err, problem.Forbidden) || errors.Is(err, problem.NoOrganization) || errors.Is(err, problem.CSRFMissing) ||
		errors.Is(err, problem.StepUpRequired) || errors.Is(err, problem.RevocationDisabled) ||
		errors.Is(err, problem.ReleaseSourceDisabled) ||
		errors.Is(err, problem.RevocationFrozen) || errors.Is(err, problem.RevocationRejected) ||
		errors.Is(err, problem.IPNotAllowed) ||
		errors.Is(err, problem.MCPDisabled) || errors.Is(err, problem.MCPToolNotAllowed) ||
		errors.Is(err, problem.MCPWriteNotEnabled) || errors.Is(err, problem.RateLimited) ||
		errors.Is(err, problem.RepositoryNotReady) || errors.Is(err, problem.OrganizationInactive) ||
		errors.Is(err, problem.SelfApproval) {
		return audit.OutcomeDenied, p.Code
	}
	return audit.OutcomeFailure, p.Code
}

// RunTx runs a pure database action. fn runs inside the scope's transaction.
//   - authorization check first; on failure: record outcome=denied, return the error.
//   - success: in the SAME transaction insert action(status=finished, outcome=success) + outbox row; commit.
//   - fn error or commit error: rollback, then in a NEW transaction insert action(finished, outcome=failure|denied,
//     error_code=<problem code>) + outbox row. The original error is returned.
func (r *ActionRunner) RunTx(ctx context.Context, scope Scope, spec ActionSpec,
	fn func(ctx context.Context, q *pgstore.Queries, rec Recorder) error) error {
	ctx = op.With(ctx, string(spec.Code))
	p, ok := principal.From(ctx)
	if !ok {
		return problem.Unauthenticated
	}
	rec := r.newRecorder(ctx, p, scope, spec)
	if err := r.authorize(p, scope, spec, rec); err != nil {
		return r.recordFinal(ctx, p, scope, rec, err)
	}
	defer r.recordPanic(ctx, p, scope, rec)
	err := r.inScope(ctx, p, scope, func(ctx context.Context, q *pgstore.Queries) error {
		if err := fn(ctx, q, rec); err != nil {
			return err
		}
		return r.insertFinished(ctx, q, rec, nil)
	})
	if err != nil {
		return r.recordFinal(ctx, p, scope, rec, err)
	}
	return nil
}

// RunTxIf is RunTx for an action that may find itself superseded: when fn reports false (a conditional update that
// changed no row, such as the final update of a user offboarding run the worker already closed, plan M20 decision
// 24), nothing is recorded and RunTxIf returns false. Authorization, failures and errors are recorded as in RunTx.
// A failure is one attempt of its own: when the final update of an offboarding run fails, its failed
// user.offboarding_completed stays, and the worker later closes the still-running run with a second, system-recorded
// user.offboarding_completed.
func (r *ActionRunner) RunTxIf(ctx context.Context, scope Scope, spec ActionSpec,
	fn func(ctx context.Context, q *pgstore.Queries, rec Recorder) (bool, error)) (bool, error) {
	ctx = op.With(ctx, string(spec.Code))
	p, ok := principal.From(ctx)
	if !ok {
		return false, problem.Unauthenticated
	}
	rec := r.newRecorder(ctx, p, scope, spec)
	if err := r.authorize(p, scope, spec, rec); err != nil {
		return false, r.recordFinal(ctx, p, scope, rec, err)
	}
	defer r.recordPanic(ctx, p, scope, rec)
	applied := false
	err := r.inScope(ctx, p, scope, func(ctx context.Context, q *pgstore.Queries) error {
		ok, err := fn(ctx, q, rec)
		if err != nil || !ok {
			return err
		}
		applied = true
		return r.insertFinished(ctx, q, rec, nil)
	})
	if err != nil {
		return false, r.recordFinal(ctx, p, scope, rec, err)
	}
	return applied, nil
}

// RunTxRefusal records an action that was refused, with the outcome of refusal (denied or failure), in the same
// transaction as the changes fn makes because of the refusal, e.g. a revocation request the issuer rejects together
// with its rejected state (plan M4c decision 8). fn's own error rolls everything back and is recorded instead.
func (r *ActionRunner) RunTxRefusal(ctx context.Context, scope Scope, spec ActionSpec, refusal error,
	fn func(ctx context.Context, q *pgstore.Queries, rec Recorder) error) error {
	ctx = op.With(ctx, string(spec.Code))
	p, ok := principal.From(ctx)
	if !ok {
		return problem.Unauthenticated
	}
	rec := r.newRecorder(ctx, p, scope, spec)
	if err := r.authorize(p, scope, spec, rec); err != nil {
		return r.recordFinal(ctx, p, scope, rec, err)
	}
	defer r.recordPanic(ctx, p, scope, rec)
	err := r.inScope(ctx, p, scope, func(ctx context.Context, q *pgstore.Queries) error {
		if err := fn(ctx, q, rec); err != nil {
			return err
		}
		return r.insertFinished(ctx, q, rec, refusal)
	})
	if err != nil {
		return r.recordFinal(ctx, p, scope, rec, err)
	}
	return refusal
}

// AfterFunc runs in the transaction of an event recorded once, after a fresh claim and the insert of its action,
// with the event's ID: state that names the event, such as a tamper finding (plan M9 decision 31).
type AfterFunc func(ctx context.Context, q *pgstore.Queries, eventID uuid.UUID) error

// runAfter runs the AfterFuncs of a freshly recorded event; nil entries are skipped.
func runAfter(ctx context.Context, q *pgstore.Queries, eventID uuid.UUID, after []AfterFunc) error {
	for _, fn := range after {
		if fn == nil {
			continue
		}
		if err := fn(ctx, q, eventID); err != nil {
			return err
		}
	}
	return nil
}

// RecordOnce records a successful event reported by a device exactly once per natural key: claim runs first in the
// same transaction and inserts the key with ON CONFLICT DO NOTHING; when the key existed (a redelivered message)
// nothing is recorded and RecordOnce returns false. after runs only when the event was recorded.
func (r *ActionRunner) RecordOnce(ctx context.Context, spec ActionSpec,
	claim func(ctx context.Context, q *pgstore.Queries) (bool, error), after ...AfterFunc) (bool, error) {
	return r.RecordOnceWith(ctx, spec, func(ctx context.Context, q *pgstore.Queries, _ Recorder) (bool, error) {
		return claim(ctx, q)
	}, after...)
}

// RecordOnceWith is RecordOnce for a claim that also changes state through the recorder (target, params, state
// changes), such as a system transition that must be recorded at most once.
func (r *ActionRunner) RecordOnceWith(ctx context.Context, spec ActionSpec,
	claim func(ctx context.Context, q *pgstore.Queries, rec Recorder) (bool, error), after ...AfterFunc) (bool, error) {
	return r.recordOnce(ctx, spec, claim, false, after...)
}

// RecordOnceOrChange is RecordOnceWith for a system change that is audited only in some cases: when claim returns
// false nothing is recorded, but the state changes it queued are still written in the same transaction. A device's
// first encryption key is such a change: it alters what the device's compile contains without being an event of its
// own (plan M22 decision 17, PDK-1185 fix round 1). Only state changes may go out unrecorded: a claim that returns
// false after queuing a command or a revocation approval fails with errUnrecordedDispatch and the transaction rolls
// back, so nothing is dispatched to a device without its audit record.
func (r *ActionRunner) RecordOnceOrChange(ctx context.Context, spec ActionSpec,
	claim func(ctx context.Context, q *pgstore.Queries, rec Recorder) (bool, error)) (bool, error) {
	return r.recordOnce(ctx, spec, claim, true)
}

func (r *ActionRunner) recordOnce(ctx context.Context, spec ActionSpec,
	claim func(ctx context.Context, q *pgstore.Queries, rec Recorder) (bool, error), changesUnrecorded bool,
	after ...AfterFunc) (bool, error) {
	ctx = op.With(ctx, string(spec.Code))
	p, ok := principal.From(ctx)
	if !ok || p.Kind != principal.KindSystem {
		return false, problem.Unauthenticated
	}
	rec := r.newRecorder(ctx, p, ScopeOrg, spec)
	recorded := false
	err := r.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		fresh, err := claim(ctx, q, rec)
		if err != nil {
			return err
		}
		if !fresh {
			if changesUnrecorded {
				if len(rec.commands) > 0 || len(rec.approved) > 0 {
					return errUnrecordedDispatch
				}
				return insertChangeEvents(ctx, q, rec.changes)
			}
			return nil
		}
		recorded = true
		if err := r.insertFinished(ctx, q, rec, nil); err != nil {
			return err
		}
		return runAfter(ctx, q, rec.id, after)
	})
	if err != nil {
		return false, err
	}
	return recorded, nil
}

// RecordReadOnce records a read of sensitive data at most once per window: authorization as in RunTx (a denied role
// is recorded as denied), then one organization transaction runs enabled and, when it reports the recording switched
// on, claim. claim returns false when the window key existed, and then nothing is recorded (no action, no outbox
// row); true records outcome success in the same transaction. A claim error (a refused read, a failed claim) rolls
// back, so no window is claimed, and is recorded as failure (plan M10 decision 18, amendment 2026-10-30 PDK-139 round
// 2). Any error before enabled has read the switch (a cancellation, a failed transaction start or settings read)
// records nothing and is returned, so the read fails: whether it was to be recorded is not known then. Once the
// switch was read as off, nothing is recorded whatever fails afterwards (amendment 2026-10-31, PDK-139 round 3).
func (r *ActionRunner) RecordReadOnce(ctx context.Context, spec ActionSpec,
	enabled func(ctx context.Context, q *pgstore.Queries) (bool, error),
	claim func(ctx context.Context, q *pgstore.Queries, rec Recorder) (bool, error)) (bool, error) {
	ctx = op.With(ctx, string(spec.Code))
	p, ok := principal.From(ctx)
	if !ok {
		return false, problem.Unauthenticated
	}
	rec := r.newRecorder(ctx, p, ScopeOrg, spec)
	if err := r.authorize(p, ScopeOrg, spec, rec); err != nil {
		return false, r.recordFinal(ctx, p, ScopeOrg, rec, err)
	}
	defer r.recordPanic(ctx, p, ScopeOrg, rec)
	recorded, on := false, false
	err := r.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		switchedOn, err := enabled(ctx, q)
		if err != nil {
			return err
		}
		if on = switchedOn; !on {
			return nil
		}
		fresh, err := claim(ctx, q, rec)
		if err != nil || !fresh {
			return err
		}
		recorded = true
		return r.insertFinished(ctx, q, rec, nil)
	})
	if err != nil {
		// on is set only once the switch was read as on: before that, or with it off, the read is not recorded.
		if !on {
			return false, err
		}
		return false, r.recordFinal(ctx, p, ScopeOrg, rec, err)
	}
	return recorded, nil
}

// RecordAllOnce records the successful events of specs (none is allowed) in one transaction of scope together with
// the state change claim makes. Contract:
//   - system principals only: any other principal is refused with problem.Unauthenticated, and ScopeOrg without an
//     organization with problem.NoOrganization (a missing context fails closed);
//   - all events or none: they are recorded exactly when claim reports true and the transaction commits; claim false
//     (or an error) records nothing, not even a failure event;
//   - claim false means its guarded change no longer applies: another replica, or an earlier attempt, already made
//     that transition and recorded its events, or another change overtook it;
//   - outside a request, the events without a CorrelationID of their own share one generated correlation ID.
//
// It serves system-observed transitions that must be recorded exactly once, such as the notifier's delivery, stall
// and resumption events (plan M9 decision 22).
func (r *ActionRunner) RecordAllOnce(ctx context.Context, scope Scope, specs []ActionSpec,
	claim func(ctx context.Context, q *pgstore.Queries) (bool, error)) (bool, error) {
	p, ok := principal.From(ctx)
	if !ok || p.Kind != principal.KindSystem {
		return false, problem.Unauthenticated
	}
	if scope == ScopeOrg && p.OrganizationID == uuid.Nil {
		return false, problem.NoOrganization
	}
	shared := r.requestCorrelation(ctx)
	if shared == "" {
		shared = newCorrelationID()
	}
	recs := make([]*recorder, len(specs))
	for i, spec := range specs {
		if spec.CorrelationID == "" {
			spec.CorrelationID = shared
		}
		recs[i] = r.newRecorder(ctx, p, scope, spec)
	}
	recorded := false
	err := r.inScope(ctx, p, scope, func(ctx context.Context, q *pgstore.Queries) error {
		fresh, err := claim(ctx, q)
		if err != nil || !fresh {
			return err
		}
		for _, rec := range recs {
			if err := r.insertFinished(ctx, q, rec, nil); err != nil {
				return err
			}
		}
		recorded = true
		return nil
	})
	if err != nil {
		return false, err
	}
	return recorded, nil
}

// RecordOnceInScope is RecordAllOnce for one event whose claim sets its target and params through the recorder: the
// same contract (system principals only; recorded exactly when claim reports true and the transaction commits; claim
// false or an error records nothing). It serves a system transition that a concurrent replica may already have made,
// such as the import of the legacy backup key (plan M15 decision 9).
func (r *ActionRunner) RecordOnceInScope(ctx context.Context, scope Scope, spec ActionSpec,
	claim func(ctx context.Context, q *pgstore.Queries, rec Recorder) (bool, error)) (bool, error) {
	ctx = op.With(ctx, string(spec.Code))
	p, ok := principal.From(ctx)
	if !ok || p.Kind != principal.KindSystem {
		return false, problem.Unauthenticated
	}
	if scope == ScopeOrg && p.OrganizationID == uuid.Nil {
		return false, problem.NoOrganization
	}
	rec := r.newRecorder(ctx, p, scope, spec)
	recorded := false
	err := r.inScope(ctx, p, scope, func(ctx context.Context, q *pgstore.Queries) error {
		fresh, err := claim(ctx, q, rec)
		if err != nil || !fresh {
			return err
		}
		if err := r.insertFinished(ctx, q, rec, nil); err != nil {
			return err
		}
		recorded = true
		return nil
	})
	if err != nil {
		return false, err
	}
	return recorded, nil
}

// recordInTx records spec as one more successful event of the system principal of ctx, in the transaction of q, for a
// transition that an event recorded once caused in the same transaction (a device's software.request opens a request:
// software_request.opened, plan M13c decision 10). It is called from an AfterFunc only, so it is recorded exactly when
// the causing event is.
func (r *ActionRunner) recordInTx(ctx context.Context, q *pgstore.Queries, spec ActionSpec) error {
	p, ok := principal.From(ctx)
	if !ok || p.Kind != principal.KindSystem {
		return problem.Unauthenticated
	}
	return r.insertFinished(ctx, q, r.newRecorder(ctx, p, ScopeOrg, spec), nil)
}

// OnceEntry is one event of RecordOnceBatch: its action and the claim of its natural key (RecordOnce). An entry
// without an audit code records no event: its Claim only applies an unaudited change of the same batch (a session
// login) and reports false. After (optional) runs when the event was recorded. Refusal (optional) records the event
// with its outcome and error code, as RecordOnceRefusal does. Annotate (optional) runs after a claim that reported the
// key new, before the event is recorded, so a param can carry what the claim found out (a withdrawal's closed, plan
// M19 D8).
type OnceEntry struct {
	Spec     ActionSpec
	Claim    func(ctx context.Context, q *pgstore.Queries) (bool, error)
	After    AfterFunc
	Refusal  error
	Annotate func(rec Recorder)
}

// RecordOnceBatch is RecordOnce for several events in one transaction, so a batch of device events costs one commit
// instead of one per event (N2, docs/operations/capacity.md): every entry records exactly one event when its key was
// new. When the batch transaction fails, every entry is recorded on its own with RecordOnce, so one bad event fails
// alone and the others are recorded exactly once. It reports which entries were recorded and the errors of the
// entries that failed.
func (r *ActionRunner) RecordOnceBatch(ctx context.Context, entries []OnceEntry) ([]bool, error) {
	p, ok := principal.From(ctx)
	if !ok || p.Kind != principal.KindSystem {
		return nil, problem.Unauthenticated
	}
	recs := make([]*recorder, len(entries))
	for i, e := range entries {
		if e.Spec.Code != "" {
			recs[i] = r.newRecorder(ctx, p, ScopeOrg, e.Spec)
		}
	}
	var recorded []bool
	err := r.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		recorded = make([]bool, len(entries))
		for i, e := range entries {
			fresh, err := e.Claim(ctx, q)
			if err != nil {
				return err
			}
			if !fresh || recs[i] == nil {
				continue
			}
			if e.Annotate != nil {
				e.Annotate(recs[i])
			}
			if err := r.insertFinished(ctx, q, recs[i], e.Refusal); err != nil {
				return err
			}
			if err := runAfter(ctx, q, recs[i].id, []AfterFunc{e.After}); err != nil {
				return err
			}
			recorded[i] = true
		}
		return nil
	})
	if err == nil {
		return recorded, nil
	}
	recorded = make([]bool, len(entries))
	var errs []error
	for i, e := range entries {
		if e.Spec.Code == "" {
			if err := r.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
				_, err := e.Claim(ctx, q)
				return err
			}); err != nil {
				errs = append(errs, fmt.Errorf("entry %d: %w", i, err))
			}
			continue
		}
		fresh, err := r.recordOnceEntry(ctx, e)
		if err != nil {
			errs = append(errs, fmt.Errorf("entry %d: %w", i, err))
			continue
		}
		recorded[i] = fresh
	}
	return recorded, errors.Join(errs...)
}

// recordOnceEntry records one entry of RecordOnceBatch on its own: RecordOnce, or RecordOnceRefusal with its refusal.
func (r *ActionRunner) recordOnceEntry(ctx context.Context, e OnceEntry) (bool, error) {
	if e.Refusal != nil {
		return r.recordOnceRefusal(ctx, e.Spec, e.Refusal, e.Claim, e.Annotate, e.After)
	}
	return r.RecordOnceWith(ctx, e.Spec, func(ctx context.Context, q *pgstore.Queries, rec Recorder) (bool, error) {
		fresh, err := e.Claim(ctx, q)
		if err == nil && fresh && e.Annotate != nil {
			e.Annotate(rec)
		}
		return fresh, err
	}, e.After)
}

// RecordOnceRefusal is RecordOnce for an event refused with refusal (recorded with its outcome and error code):
// claim inserts the natural key in the same transaction, and a key that existed records nothing. after runs only when
// the event was recorded.
func (r *ActionRunner) RecordOnceRefusal(ctx context.Context, spec ActionSpec, refusal error,
	claim func(ctx context.Context, q *pgstore.Queries) (bool, error), after ...AfterFunc) (bool, error) {
	return r.recordOnceRefusal(ctx, spec, refusal, claim, nil, after...)
}

// recordOnceRefusal is RecordOnceRefusal with the Annotate of a OnceEntry (nil: none).
func (r *ActionRunner) recordOnceRefusal(ctx context.Context, spec ActionSpec, refusal error,
	claim func(ctx context.Context, q *pgstore.Queries) (bool, error), annotate func(rec Recorder),
	after ...AfterFunc) (bool, error) {
	ctx = op.With(ctx, string(spec.Code))
	p, ok := principal.From(ctx)
	if !ok || p.Kind != principal.KindSystem {
		return false, problem.Unauthenticated
	}
	rec := r.newRecorder(ctx, p, ScopeOrg, spec)
	recorded := false
	err := r.org.InOrg(ctx, func(ctx context.Context, q *pgstore.Queries) error {
		fresh, err := claim(ctx, q)
		if err != nil || !fresh {
			return err
		}
		if annotate != nil {
			annotate(rec)
		}
		recorded = true
		if err := r.insertFinished(ctx, q, rec, refusal); err != nil {
			return err
		}
		return runAfter(ctx, q, rec.id, after)
	})
	if err != nil {
		return false, err
	}
	return recorded, nil
}

// RecordRejected records a privileged action that was rejected before its use case ran (malformed request, missing
// CSRF header): exactly one event, denied when the principal may not perform the action at all, otherwise with the
// rejection's outcome. It returns the error to send to the client.
func (r *ActionRunner) RecordRejected(ctx context.Context, scope Scope, spec ActionSpec, rejection error) error {
	ctx = op.With(ctx, string(spec.Code))
	return r.RunTx(ctx, scope, spec, func(context.Context, *pgstore.Queries, Recorder) error { return rejection })
}

// RecordRefusal records a privileged action refused before its use case ran by a check that precedes the role and
// step-up checks (the MCP guard, plan M14 §3.4 item 20): exactly one event with the refusal's own outcome and code,
// so that an MCP session asking for a step-up action learns that the MCP never offers it rather than that a step-up
// is missing. It returns the refusal.
func (r *ActionRunner) RecordRefusal(ctx context.Context, scope Scope, spec ActionSpec, refusal error) error {
	ctx = op.With(ctx, string(spec.Code))
	p, ok := principal.From(ctx)
	if !ok {
		return problem.Unauthenticated
	}
	return r.recordFinal(ctx, p, scope, r.newRecorder(ctx, p, scope, spec), refusal)
}

// recordPanic records a panicking use case as failure (error_code internal) and re-panics for the HTTP recovery
// middleware, so even a crash inside a request leaves exactly one event.
func (r *ActionRunner) recordPanic(ctx context.Context, p principal.Principal, scope Scope, rec *recorder) {
	if v := recover(); v != nil {
		// The panic is re-raised, so there is no caller to report the gate's refusal to.
		_ = r.recordFinal(ctx, p, scope, rec, fmt.Errorf("panic: %v", v))
		panic(v)
	}
}

// RunExternal runs an action with side effects outside PostgreSQL.
//
//	tx1: prepare(ctx, q, rec) + insert action(status=started) + the state changes prepare queued; commit.
//	external(ctx) runs outside any transaction.
//	tx2: finalize(ctx, q, rec, externalErr) + update action to finished with outcome + outbox row; commit.
//
// A crash between tx1 and tx2 leaves a started action that the reaper finalizes as outcome=unknown.
func (r *ActionRunner) RunExternal(ctx context.Context, scope Scope, spec ActionSpec,
	prepare func(ctx context.Context, q *pgstore.Queries, rec Recorder) error,
	external func(ctx context.Context) error,
	finalize func(ctx context.Context, q *pgstore.Queries, rec Recorder, externalErr error) error) error {
	ctx = op.With(ctx, string(spec.Code))
	p, ok := principal.From(ctx)
	if !ok {
		return problem.Unauthenticated
	}
	rec := r.newRecorder(ctx, p, scope, spec)
	if err := r.authorize(p, scope, spec, rec); err != nil {
		return r.recordFinal(ctx, p, scope, rec, err)
	}

	err := func() error {
		defer r.recordPanic(ctx, p, scope, rec)
		return r.inScope(ctx, p, scope, func(ctx context.Context, q *pgstore.Queries) error {
			if err := prepare(context.WithValue(ctx, externalPrepareKey{}, true), q, rec); err != nil {
				return err
			}
			return r.insertStarted(ctx, q, rec)
		})
	}()
	if err != nil {
		return r.recordFinal(ctx, p, scope, rec, err)
	}

	if r.externalDelay > 0 {
		slog.WarnContext(ctx, "development test hook: delaying external call", "delay", r.externalDelay, "action_id", rec.id)
		select {
		case <-time.After(r.externalDelay):
		case <-ctx.Done():
		}
	}
	externalErr := external(ctx)

	// The outcome must be recorded even if the request was canceled meanwhile.
	finCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	var finalizeErr error
	err = r.inScope(finCtx, p, scope, func(ctx context.Context, q *pgstore.Queries) error {
		if finalizeErr = finalize(ctx, q, rec, externalErr); finalizeErr != nil {
			return finalizeErr
		}
		if externalErr == nil {
			// An approved change request whose gate passed in prepare ends with the recorded success (ADR 0061 decision 4).
			if err := finishDeferredChangeRequest(ctx, q); err != nil {
				return err
			}
		}
		return r.finishStarted(ctx, q, rec, externalErr)
	})
	if err != nil {
		markDeferredOutcomeUnknown(ctx)
		// tx2 failed: finalize the action as failure in a new transaction; if that fails too, the reaper does it.
		cause := err
		if externalErr != nil {
			cause = externalErr
		}
		if ferr := r.inScope(finCtx, p, scope, func(ctx context.Context, q *pgstore.Queries) error {
			return r.finishStarted(ctx, q, rec, cause)
		}); ferr != nil {
			slog.ErrorContext(ctx, "audit: could not finalize action; the reaper will record it as unknown",
				"action_id", rec.id, "code", rec.code, "error", ferr)
		}
		if externalErr != nil {
			return externalErr
		}
		return err
	}
	return externalErr
}

// RunExternalInPendingDeletion is RunExternal for a platform administrator acting inside one organization whose
// deletion is pending: the second narrow exception to architecture §5 rule 4 (ADR 0052 amendment b decision 8), used
// only by the encrypted recovery export. Its transactions run in the organization through
// OrgPool.InPendingDeletionOrg, and its event is recorded in the organization's own log, a denial included. When the
// organization cannot be entered (no deletion pending), the transactions run in the platform scope instead, where
// prepare finds the organization's state and refuses; the event still names the organization, or, for an unknown
// organization (known false), the platform pseudo-organization. An organization that is deleting or deleted is never
// written through the platform pool: InPendingDeletionOrg refuses it with problem.OrganizationInactive, recorded as
// organization.inactive_denied in the platform pseudo-organization (plan M17 amendment h point 2).
func (r *ActionRunner) RunExternalInPendingDeletion(ctx context.Context, org uuid.UUID, known bool, spec ActionSpec,
	prepare func(ctx context.Context, q *pgstore.Queries, rec Recorder) error,
	external func(ctx context.Context) error,
	finalize func(ctx context.Context, q *pgstore.Queries, rec Recorder, externalErr error) error) error {
	platform := r.platform.InPlatform
	if r.platformTx != nil {
		platform = r.platformTx
	}
	in := *r
	in.pendingOrg = org
	in.platformTx = func(ctx context.Context, fn func(ctx context.Context, q *pgstore.Queries) error) error {
		// The record of an inactive organization's refusal runs as the system, in the platform scope.
		if p, _ := principal.From(ctx); p.Kind != principal.KindPlatformAdmin {
			return platform(ctx, fn)
		}
		err := r.org.InPendingDeletionOrg(ctx, r.platform, org, fn)
		if errors.Is(err, db.ErrNotPendingDeletion) {
			return platform(ctx, fn)
		}
		return err
	}
	if known {
		spec.organization = org
	}
	return in.RunExternal(ctx, ScopePlatform, spec, prepare, external, finalize)
}

func (r *ActionRunner) inScope(ctx context.Context, p principal.Principal, scope Scope,
	fn func(ctx context.Context, q *pgstore.Queries) error) error {
	if scope == ScopeOrg && p.OrganizationID != uuid.Nil {
		return r.org.InOrg(ctx, fn)
	}
	if r.platformTx != nil {
		return r.platformTx(ctx, fn)
	}
	return r.platform.InPlatform(ctx, fn)
}

// recordFinal writes action(finished, failure|denied) + outbox in a new transaction after a failed attempt. It
// returns the error to report: cause, or the gate's refusal when the organization turned out to be deleting or
// deleted.
func (r *ActionRunner) recordFinal(ctx context.Context, p principal.Principal, scope Scope, rec *recorder,
	cause error) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	if org := r.gatedOrg(p, scope); org != uuid.Nil && errors.Is(cause, problem.OrganizationInactive) {
		r.recordInactiveDenied(ctx, p, org, rec, cause)
		return cause
	}
	// Denials of organization actions by principals without an organization go to the platform pseudo-organization.
	if scope == ScopeOrg && p.OrganizationID == uuid.Nil {
		rec.org = audit.PlatformOrganizationID
	}
	// An organization principal may not use the platform scope; its denied platform action is recorded in its own
	// organization, where its auditors can see it.
	if scope == ScopePlatform && p.Kind == principal.KindAdmin && p.OrganizationID != uuid.Nil {
		scope = ScopeOrg
		rec.org = p.OrganizationID
	}
	err := r.inScope(ctx, p, scope, func(ctx context.Context, q *pgstore.Queries) error {
		return r.insertFinished(ctx, q, rec, cause)
	})
	// A refusal that comes before the gate (role, step-up, MCP guard) or a failure after it cannot be recorded in an
	// organization that is deleting or deleted: the gate refuses the record too, and the event would be lost
	// (PDK-1113). The organization's unavailability wins, as it would have refused the attempt anyway: the one event
	// is organization.inactive_denied and the caller gets organization_inactive, matching the event.
	if org := r.gatedOrg(p, scope); org != uuid.Nil && db.IsOrganizationUnavailable(err) {
		r.recordInactiveDenied(ctx, p, org, rec, err)
		return err
	}
	if err != nil {
		slog.ErrorContext(ctx, "audit: could not record failed action", "action_id", rec.id, "code", rec.code,
			"cause", cause, "error", err)
	}
	return cause
}

// gatedOrg is the organization whose offboarding gate the record of an attempt in scope passes, or uuid.Nil.
func (r *ActionRunner) gatedOrg(p principal.Principal, scope Scope) uuid.UUID {
	switch {
	case scope == ScopeOrg && p.OrganizationID != uuid.Nil:
		return p.OrganizationID
	case scope == ScopePlatform && r.pendingOrg != uuid.Nil:
		return r.pendingOrg
	}
	return uuid.Nil
}

// recordInactiveDenied records an organization action refused because its organization is deleting or deleted as
// organization.inactive_denied in the platform pseudo-organization: the gate refuses every write into the
// organization, and a row written after the delete loop would make the offboarding's finalize fail (plan M17
// amendment 2026-11-14 f point 1). The attempt's actor and target are kept; its own code is a param only.
func (r *ActionRunner) recordInactiveDenied(ctx context.Context, p principal.Principal, org uuid.UUID, rec *recorder,
	cause error) {
	if r.platformTx == nil && r.platform == nil {
		slog.WarnContext(ctx, "audit: no platform scope to record the refusal of an inactive organization",
			"action_id", rec.id, "code", rec.code, "organization_id", org)
		return
	}
	denied := *rec
	denied.code = audit.CodeOrganizationInactiveDenied
	denied.org = audit.PlatformOrganizationID
	denied.params = map[string]any{"organization_id": org.String(), "attempted_code": string(rec.code),
		"status": db.OrganizationUnavailableStatus(cause)}
	denied.changes, denied.commands, denied.approved = nil, nil, nil
	// The platform scope needs a platform principal; the refused principal stays the event's actor.
	sys := principal.With(ctx, principal.Principal{Kind: principal.KindSystem, Display: p.Display})
	err := r.inScope(sys, principal.Principal{Kind: principal.KindSystem}, ScopePlatform,
		func(ctx context.Context, q *pgstore.Queries) error { return r.insertFinished(ctx, q, &denied, cause) })
	if err != nil {
		slog.ErrorContext(ctx, "audit: could not record the refusal of an inactive organization", "action_id", rec.id,
			"code", rec.code, "organization_id", org, "error", err)
	}
}

// insertStarted records the started action and writes the state changes prepare queued: they must not wait for the
// external call (e.g. a lock reaches the devices even when Authentik is down, architecture §9.5).
func (r *ActionRunner) insertStarted(ctx context.Context, q *pgstore.Queries, rec *recorder) error {
	actor, target, params, err := encodeParts(rec)
	if err != nil {
		return err
	}
	if err := q.InsertAction(ctx, pgstore.InsertActionParams{
		ID: rec.id, OrganizationID: rec.org, Code: string(rec.code), Status: "started",
		Actor: actor, Target: target, Params: params, CorrelationID: rec.correlated, StartedAt: rec.startedAt,
		Source: &rec.source,
	}); err != nil {
		return err
	}
	if err := insertStateChanges(ctx, q, rec); err != nil {
		return err
	}
	rec.changes, rec.commands, rec.approved = nil, nil, nil
	return nil
}

func (r *ActionRunner) insertFinished(ctx context.Context, q *pgstore.Queries, rec *recorder, cause error) error {
	outcome, code := OutcomeOf(cause)
	finished := audit.Timestamp(r.now())
	actor, target, params, err := encodeParts(rec)
	if err != nil {
		return err
	}
	o := string(outcome)
	if err := q.InsertAction(ctx, pgstore.InsertActionParams{
		ID: rec.id, OrganizationID: rec.org, Code: string(rec.code), Status: "finished", Outcome: &o,
		Actor: actor, Target: target, Params: params, ErrorCode: nonEmpty(code), CorrelationID: rec.correlated,
		StartedAt: rec.startedAt, FinishedAt: &finished, Source: &rec.source,
	}); err != nil {
		return err
	}
	if outcome == audit.OutcomeSuccess {
		if err := insertStateChanges(ctx, q, rec); err != nil {
			return err
		}
	}
	return insertOutbox(ctx, q, rec, outcome, code, finished)
}

// errUnrecordedDispatch refuses a RecordOnceOrChange claim that queued a command or a revocation approval without
// recording an action: only state changes may leave unrecorded.
var errUnrecordedDispatch = errors.New("app: a command or revocation approval queued without an audit record")

// insertChangeEvents writes state changes to the outbox.
func insertChangeEvents(ctx context.Context, q *pgstore.Queries, changes []statechange.Event) error {
	for _, ev := range changes {
		payload, err := json.Marshal(ev)
		if err != nil {
			return err
		}
		if err := q.InsertOutbox(ctx, pgstore.InsertOutboxParams{
			OrganizationID: ev.OrganizationID, Subject: statechange.Subject(ev),
			MsgID: uuid.Must(uuid.NewV7()).String(), Payload: payload,
		}); err != nil {
			return err
		}
	}
	return nil
}

// insertStateChanges writes the queued state changes, command.issued and revocation.approved messages of a
// successful action to the outbox.
func insertStateChanges(ctx context.Context, q *pgstore.Queries, rec *recorder) error {
	if err := insertChangeEvents(ctx, q, rec.changes); err != nil {
		return err
	}
	for _, id := range rec.commands {
		payload, err := json.Marshal(devicecommand.Issued{OrganizationID: rec.org, CommandID: id})
		if err != nil {
			return err
		}
		if err := q.InsertOutbox(ctx, pgstore.InsertOutboxParams{
			OrganizationID: rec.org, Subject: devicecommand.Subject(rec.org), MsgID: id.String(), Payload: payload,
		}); err != nil {
			return err
		}
	}
	for _, id := range rec.approved {
		payload, err := json.Marshal(revocation.Approved{OrganizationID: rec.org, RequestID: id})
		if err != nil {
			return err
		}
		if err := q.InsertOutbox(ctx, pgstore.InsertOutboxParams{
			OrganizationID: rec.org, Subject: revocation.Subject(rec.org), MsgID: "revocation:" + id.String(), Payload: payload,
		}); err != nil {
			return err
		}
	}
	return nil
}

func (r *ActionRunner) finishStarted(ctx context.Context, q *pgstore.Queries, rec *recorder, cause error) error {
	outcome, code := OutcomeOf(cause)
	finished := audit.Timestamp(r.now())
	_, target, params, err := encodeParts(rec)
	if err != nil {
		return err
	}
	o := string(outcome)
	n, err := q.FinishAction(ctx, pgstore.FinishActionParams{
		ID: rec.id, Outcome: &o, ErrorCode: nonEmpty(code), Target: target, Params: params,
		OrganizationID: rec.org, FinishedAt: &finished,
	})
	if err != nil {
		return err
	}
	if n != 1 {
		return fmt.Errorf("app: action %s is not in state started", rec.id)
	}
	if outcome == audit.OutcomeSuccess {
		if err := insertStateChanges(ctx, q, rec); err != nil {
			return err
		}
	}
	return insertOutbox(ctx, q, rec, outcome, code, finished)
}

func insertOutbox(ctx context.Context, q *pgstore.Queries, rec *recorder, outcome audit.Outcome, errorCode string, at time.Time) error {
	ev := rec.event(outcome, errorCode, at)
	payload, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	return q.InsertOutbox(ctx, pgstore.InsertOutboxParams{
		OrganizationID: rec.org, Subject: audit.Subject(rec.org, ev.Source), MsgID: rec.id.String(), Payload: payload,
	})
}

// event is the audit event the outbox carries for rec.
func (rec *recorder) event(outcome audit.Outcome, errorCode string, at time.Time) audit.Event {
	return audit.Event{
		Schema: audit.Schema, EventID: rec.id, OrganizationID: rec.org, OccurredAt: at, Code: rec.code,
		Outcome: outcome, Actor: rec.actor, Target: rec.target, Source: rec.source,
		Params: maps.Clone(rec.params), ErrorCode: errorCode, CorrelationID: rec.correlated,
	}
}

func encodeParts(rec *recorder) (actor, target, params json.RawMessage, err error) {
	if actor, err = json.Marshal(rec.actor); err != nil {
		return nil, nil, nil, err
	}
	if rec.target != nil {
		if target, err = json.Marshal(rec.target); err != nil {
			return nil, nil, nil, err
		}
	}
	if params, err = json.Marshal(rec.params); err != nil {
		return nil, nil, nil, err
	}
	return actor, target, params, nil
}

func nonEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
