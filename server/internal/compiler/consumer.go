package compiler

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"time"

	"github.com/google/uuid"
	amqp "github.com/rabbitmq/amqp091-go"

	"github.com/phischl/paddock-mdm/server/internal/domain/statechange"
)

// Batching of state changes: the compiler waits until a partition has been quiet for Debounce (at most MaxWait), so
// a bulk change produces one version per device (architecture §7.1).
const (
	Prefetch   = 500
	Debounce   = 2 * time.Second
	MaxWait    = 10 * time.Second
	RetryPause = 5 * time.Second
	// MaxRetryPause bounds the growing pause between the retries of a queue whose compiles keep failing (an OpenBao
	// sealed for hours, for example).
	MaxRetryPause = 80 * time.Second
)

// retryState is the failure streak of one organization on one queue's consumer: the pause before it is recompiled
// doubles from RetryPause up to MaxRetryPause, and a failure is logged as a warning only when
// it starts a streak or its error differs from the previous one, so a long outage leaves a few lines, not one every few
// seconds.
type retryState struct {
	failures  int
	lastErr   string
	notBefore time.Time
}

// failed records a failed compile and returns the pause before the next attempt and whether to log the failure as a
// warning.
func (r *retryState) failed(err error) (pause time.Duration, warn bool) {
	r.failures++
	warn = r.failures == 1 || err.Error() != r.lastErr
	r.lastErr = err.Error()
	pause = RetryPause
	for i := 1; i < r.failures && pause < MaxRetryPause; i++ {
		pause *= 2
	}
	return min(pause, MaxRetryPause), warn
}

// succeeded ends a streak and returns the number of failed compiles it had.
func (r *retryState) succeeded() int {
	n := r.failures
	r.failures, r.lastErr = 0, ""
	return n
}

// pending is a valid state change and its delivery.
type pending struct {
	d  amqp.Delivery
	ev statechange.Event
}

// dirtyOrg is an organization whose last compile failed: its failure streak and whether one of the state changes it
// absorbed was forced, so the recompile forces too (plan M6c decision 19).
type dirtyOrg struct {
	retryState
	force bool
}

// consumerState is what one queue's consumer keeps between batches: the dirty organizations, one entry each, whose
// compile failed (decisions-alpha13 §M24 option d). Their state changes are acknowledged, so a long outage never
// fills the prefetch window or outlives the broker's consumer timeout, and each dirty organization is recompiled as a
// whole once its pause ends. A session that ends hands its set to the reconcile loop (handOver), and a crash loses the
// set, not the work: the first reconcile round after a start recompiles every organization (Reconcile, keysChanged).
type consumerState struct {
	now   func() time.Time
	dirty map[uuid.UUID]*dirtyOrg
}

func newConsumerState(now func() time.Time) *consumerState {
	return &consumerState{now: now, dirty: map[uuid.UUID]*dirtyOrg{}}
}

// due returns the org-scope state changes of the dirty organizations whose pause ended.
func (s *consumerState) due() []statechange.Event {
	now := s.now()
	var out []statechange.Event
	for org, d := range s.dirty {
		if !now.Before(d.notBefore) {
			out = append(out, statechange.Event{OrganizationID: org, Scope: statechange.ScopeOrg, ID: org, Force: d.force})
		}
	}
	slices.SortFunc(out, func(a, b statechange.Event) int { return compareIDs(a.OrganizationID, b.OrganizationID) })
	return out
}

// wake fires when the earliest dirty organization's pause ends; nil without dirty organizations.
func (s *consumerState) wake() <-chan time.Time {
	var next time.Time
	for _, d := range s.dirty {
		if next.IsZero() || d.notBefore.Before(next) {
			next = d.notBefore
		}
	}
	if len(s.dirty) == 0 {
		return nil
	}
	return time.After(max(next.Sub(s.now()), 0))
}

// failed marks org dirty after a failed compile of events and logs the failure once per change of state: when the
// streak starts or its error changes.
func (s *consumerState) failed(ctx context.Context, org uuid.UUID, events []statechange.Event, err error) {
	d := s.dirty[org]
	if d == nil {
		d = &dirtyOrg{}
		s.dirty[org] = d
	}
	d.force = d.force || slices.ContainsFunc(events, func(ev statechange.Event) bool { return ev.Force })
	pause, warn := d.failed(err)
	d.notBefore = s.now().Add(pause)
	if warn {
		slog.WarnContext(ctx, "compile failed; recompiling the organization later", "organization_id", org,
			"retry_in", pause, "error", err)
	} else {
		slog.DebugContext(ctx, "compile failed again", "organization_id", org, "retry_in", pause, "failures", d.failures)
	}
}

// succeeded clears org's dirty entry after a compile of the whole organization.
func (s *consumerState) succeeded(ctx context.Context, org uuid.UUID) {
	if d := s.dirty[org]; d != nil {
		slog.InfoContext(ctx, "compile recovered", "organization_id", org, "failed_compiles", d.succeeded())
		delete(s.dirty, org)
	}
}

// Handle is the mq.ConsumeFunc of one state partition queue. A state change is acknowledged once its organization's
// compile was attempted. An organization whose compile failed becomes dirty and is recompiled as a whole after a
// growing pause, while the other organizations' state changes keep flowing (content-equal devices are skipped).
func (c *Compiler) Handle(ctx context.Context, _ *amqp.Channel, deliveries <-chan amqp.Delivery) error {
	return c.handle(ctx, deliveries, Debounce)
}

// HandlePriority is the mq.ConsumeFunc of the priority queue (user lock and unlock, login suspension): the same as
// Handle without the debounce, so the bundle is available within seconds (architecture §9.5).
func (c *Compiler) HandlePriority(ctx context.Context, _ *amqp.Channel, deliveries <-chan amqp.Delivery) error {
	return c.handle(ctx, deliveries, 0)
}

func (c *Compiler) handle(ctx context.Context, deliveries <-chan amqp.Delivery, debounce time.Duration) error {
	st := newConsumerState(time.Now)
	// mq.Consumer.Run starts a new session after every reconnect; the dirty set must outlive this one.
	defer c.handOver(st)
	for {
		if due := st.due(); len(due) > 0 {
			c.compileDirty(ctx, due, st)
			continue
		}
		batch, open := collect(ctx, deliveries, debounce, MaxWait, Prefetch, st.wake())
		if len(batch) > 0 {
			if err := c.process(ctx, batch, st); err != nil {
				return err
			}
		}
		if !open || ctx.Err() != nil {
			return errors.New("delivery channel closed")
		}
	}
}

// handOver passes the dirty organizations of an ending session to the reconcile loop.
func (c *Compiler) handOver(st *consumerState) {
	if len(st.dirty) == 0 {
		return
	}
	c.handedOverMu.Lock()
	defer c.handedOverMu.Unlock()
	if c.handedOver == nil {
		c.handedOver = map[uuid.UUID]bool{}
	}
	for org := range st.dirty {
		c.handedOver[org] = true
	}
}

// takeHandedOver returns and clears the organizations ended sessions handed over.
func (c *Compiler) takeHandedOver() map[uuid.UUID]bool {
	c.handedOverMu.Lock()
	defer c.handedOverMu.Unlock()
	out := c.handedOver
	c.handedOver = nil
	return out
}

// compileDirty recompiles the dirty organizations of due.
func (c *Compiler) compileDirty(ctx context.Context, due []statechange.Event, st *consumerState) {
	failed := map[uuid.UUID]error{}
	for _, f := range c.compileEach(ctx, due) {
		failed[f.org] = f.err
	}
	for _, ev := range due {
		if err, ok := failed[ev.OrganizationID]; ok {
			st.failed(ctx, ev.OrganizationID, nil, err)
			continue
		}
		st.succeeded(ctx, ev.OrganizationID)
	}
}

// process dead-letters the invalid state changes of a batch and compiles the rest.
func (c *Compiler) process(ctx context.Context, batch []amqp.Delivery, st *consumerState) error {
	var items []pending
	for _, d := range batch {
		var ev statechange.Event
		if err := json.Unmarshal(d.Body, &ev); err != nil || !ev.Valid() {
			slog.ErrorContext(ctx, "invalid state change dead-lettered", "message_id", d.MessageId)
			if err := d.Reject(false); err != nil {
				return err
			}
			continue
		}
		items = append(items, pending{d: d, ev: ev})
	}
	return c.compileBatch(ctx, items, st)
}

// compileBatch compiles the state changes of the organizations that are not dirty and acknowledges every state change
// of the batch: one of a dirty organization is covered by its pending recompile, and an organization whose compile
// fails becomes dirty.
func (c *Compiler) compileBatch(ctx context.Context, items []pending, st *consumerState) error {
	now := st.now()
	var events []statechange.Event
	oldest := now
	for _, p := range items {
		if d := st.dirty[p.ev.OrganizationID]; d != nil {
			d.force = d.force || p.ev.Force
			continue
		}
		events = append(events, p.ev)
		if !p.d.Timestamp.IsZero() && p.d.Timestamp.Before(oldest) {
			oldest = p.d.Timestamp
		}
	}
	failures := c.compileEach(ctx, events)
	if len(failures) == 0 && len(events) > 0 {
		metricLatency.Observe(time.Since(oldest).Seconds())
	}
	for _, f := range failures {
		st.failed(ctx, f.org, slices.DeleteFunc(slices.Clone(events), func(ev statechange.Event) bool {
			return ev.OrganizationID != f.org
		}), f.err)
	}
	for _, p := range items {
		if err := p.d.Ack(false); err != nil {
			return err
		}
	}
	return nil
}

// collect waits for the first delivery, then gathers more until none arrived for quiet, maxWait passed or max
// deliveries are collected. wake (nil: never) ends the wait for the first delivery with an empty batch, so dirty
// organizations are recompiled on time.
func collect(ctx context.Context, deliveries <-chan amqp.Delivery, quiet, maxWait time.Duration, maxCount int,
	wake <-chan time.Time,
) ([]amqp.Delivery, bool) {
	var batch []amqp.Delivery
	select {
	case <-ctx.Done():
		return nil, false
	case <-wake:
		return nil, true
	case d, ok := <-deliveries:
		if !ok {
			return nil, false
		}
		batch = append(batch, d)
	}
	deadline := time.NewTimer(maxWait)
	defer deadline.Stop()
	for len(batch) < maxCount {
		idle := time.NewTimer(quiet)
		select {
		case <-ctx.Done():
			idle.Stop()
			return batch, false
		case <-deadline.C:
			idle.Stop()
			return batch, true
		case <-idle.C:
			return batch, true
		case d, ok := <-deliveries:
			idle.Stop()
			if !ok {
				return batch, false
			}
			batch = append(batch, d)
		}
	}
	return batch, true
}
