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

// retryState is the failure streak of one organization on one queue's consumer: the pause before its failed state
// changes are compiled again doubles from RetryPause up to MaxRetryPause, and a failure is logged as a warning only when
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

// consumerState is what one queue's consumer keeps between batches: the failure streak of each organization in
// backoff and the state changes it holds unacknowledged until that organization's next attempt. Holding them in the
// consumer instead of requeueing keeps the queue moving for every other organization; were the consumer to stop, the
// broker redelivers them.
type consumerState struct {
	now  func() time.Time
	orgs map[uuid.UUID]*retryState
	held []pending
}

func newConsumerState(now func() time.Time) *consumerState {
	return &consumerState{now: now, orgs: map[uuid.UUID]*retryState{}}
}

// backingOff reports whether org waits for its next attempt.
func (s *consumerState) backingOff(org uuid.UUID, now time.Time) bool {
	r := s.orgs[org]
	return r != nil && now.Before(r.notBefore)
}

// hold keeps p until its organization's next attempt. A state change equal to one already held is acknowledged at
// once: the held one recompiles the same scope, so it is not lost, and a long backoff cannot fill the prefetch window
// with repeats.
func (s *consumerState) hold(p pending) error {
	if slices.ContainsFunc(s.held, func(h pending) bool { return h.ev == p.ev }) {
		return p.d.Ack(false)
	}
	s.held = append(s.held, p)
	return nil
}

// due takes the held state changes whose organization may be attempted again.
func (s *consumerState) due() []pending {
	now := s.now()
	var out []pending
	s.held = slices.DeleteFunc(s.held, func(p pending) bool {
		if s.backingOff(p.ev.OrganizationID, now) {
			return false
		}
		out = append(out, p)
		return true
	})
	return out
}

// wake fires when the earliest held organization may be attempted again; nil without held state changes.
func (s *consumerState) wake() <-chan time.Time {
	var next time.Time
	for _, p := range s.held {
		r := s.orgs[p.ev.OrganizationID]
		if r == nil {
			return time.After(0)
		}
		if next.IsZero() || r.notBefore.Before(next) {
			next = r.notBefore
		}
	}
	if next.IsZero() {
		return nil
	}
	return time.After(max(next.Sub(s.now()), 0))
}

// Handle is the mq.ConsumeFunc of one state partition queue. A state change is acknowledged after its organization's
// devices are published; one of an organization whose compile failed is held and compiled again after a growing pause,
// while the other organizations' state changes keep flowing (content-equal devices are skipped on retry).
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
	for {
		if due := st.due(); len(due) > 0 {
			if err := c.compileBatch(ctx, due, st); err != nil {
				return err
			}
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

// compileBatch compiles the state changes whose organization is not in backoff and acknowledges those of every
// organization that compiled; the state changes of an organization in backoff or whose compile failed are held for its
// next attempt.
func (c *Compiler) compileBatch(ctx context.Context, items []pending, st *consumerState) error {
	now := st.now()
	var run []pending
	for _, p := range items {
		if st.backingOff(p.ev.OrganizationID, now) {
			if err := st.hold(p); err != nil {
				return err
			}
			continue
		}
		run = append(run, p)
	}
	if len(run) == 0 {
		return nil
	}
	events := make([]statechange.Event, len(run))
	oldest := now
	for i, p := range run {
		events[i] = p.ev
		if !p.d.Timestamp.IsZero() && p.d.Timestamp.Before(oldest) {
			oldest = p.d.Timestamp
		}
	}
	failed := map[uuid.UUID]error{}
	for _, f := range c.compileEach(ctx, events) {
		failed[f.org] = f.err
	}
	if len(failed) == 0 {
		metricLatency.Observe(time.Since(oldest).Seconds())
	}
	for org, err := range failed {
		r := st.orgs[org]
		if r == nil {
			r = &retryState{}
			st.orgs[org] = r
		}
		pause, warn := r.failed(err)
		r.notBefore = now.Add(pause)
		if warn {
			slog.WarnContext(ctx, "compile failed; retrying the organization's state changes later", "organization_id", org,
				"retry_in", pause, "error", err)
		} else {
			slog.DebugContext(ctx, "compile failed again", "organization_id", org, "retry_in", pause, "failures", r.failures)
		}
	}
	for _, p := range run {
		if _, ok := failed[p.ev.OrganizationID]; ok {
			if err := st.hold(p); err != nil {
				return err
			}
			continue
		}
		if r := st.orgs[p.ev.OrganizationID]; r != nil {
			slog.InfoContext(ctx, "compile recovered", "organization_id", p.ev.OrganizationID, "failed_compiles", r.succeeded())
			delete(st.orgs, p.ev.OrganizationID)
		}
		if err := p.d.Ack(false); err != nil {
			return err
		}
	}
	return nil
}

// collect waits for the first delivery, then gathers more until none arrived for quiet, maxWait passed or max
// deliveries are collected. wake (nil: never) ends the wait for the first delivery with an empty batch, so held state
// changes are attempted on time.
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
