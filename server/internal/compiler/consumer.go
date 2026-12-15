package compiler

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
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

// retryState is the failure streak of one queue's consumer: the pause before a failed batch is requeued doubles from
// RetryPause up to MaxRetryPause, and a failure is logged as a warning only when it starts a streak or its error
// differs from the previous one, so a long outage leaves a few lines, not one every few seconds per organization.
type retryState struct {
	failures int
	lastErr  string
}

// failed records a failed batch and returns the pause before requeueing it and whether to log the failure as a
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

// succeeded ends a streak and returns the number of failed batches it had.
func (r *retryState) succeeded() int {
	n := r.failures
	r.failures, r.lastErr = 0, ""
	return n
}

// Handle is the mq.ConsumeFunc of one state partition queue. A batch is acknowledged after all of its devices are
// published; a failure requeues the whole batch (content-equal devices are skipped on retry).
func (c *Compiler) Handle(ctx context.Context, _ *amqp.Channel, deliveries <-chan amqp.Delivery) error {
	return c.handle(ctx, deliveries, Debounce)
}

// HandlePriority is the mq.ConsumeFunc of the priority queue (user lock and unlock, login suspension): the same as
// Handle without the debounce, so the bundle is available within seconds (architecture §9.5).
func (c *Compiler) HandlePriority(ctx context.Context, _ *amqp.Channel, deliveries <-chan amqp.Delivery) error {
	return c.handle(ctx, deliveries, 0)
}

func (c *Compiler) handle(ctx context.Context, deliveries <-chan amqp.Delivery, debounce time.Duration) error {
	var retry retryState
	for {
		batch, open := collect(ctx, deliveries, debounce, MaxWait, Prefetch)
		if len(batch) > 0 {
			if err := c.process(ctx, batch, &retry); err != nil {
				return err
			}
		}
		if !open || ctx.Err() != nil {
			return errors.New("delivery channel closed")
		}
	}
}

// process compiles a batch; the deliveries of every organization that compiled are acknowledged and those of a failed
// organization are requeued after the streak's pause, so one organization's failure never holds back the others'
// bundles.
func (c *Compiler) process(ctx context.Context, batch []amqp.Delivery, retry *retryState) error {
	var events []statechange.Event
	var valid []amqp.Delivery
	oldest := time.Now()
	for _, d := range batch {
		var ev statechange.Event
		if err := json.Unmarshal(d.Body, &ev); err != nil || !ev.Valid() {
			slog.ErrorContext(ctx, "invalid state change dead-lettered", "message_id", d.MessageId)
			if err := d.Reject(false); err != nil {
				return err
			}
			continue
		}
		events = append(events, ev)
		valid = append(valid, d)
		if !d.Timestamp.IsZero() && d.Timestamp.Before(oldest) {
			oldest = d.Timestamp
		}
	}
	if len(valid) == 0 {
		return nil
	}
	failed := c.compileEach(ctx, events)
	if len(failed) == 0 {
		if n := retry.succeeded(); n > 0 {
			slog.InfoContext(ctx, "compile recovered", "failed_batches", n)
		}
		metricLatency.Observe(time.Since(oldest).Seconds())
	}
	requeue := map[uuid.UUID]bool{}
	errs := make([]error, 0, len(failed))
	for _, f := range failed {
		requeue[f.org] = true
		errs = append(errs, f.err)
	}
	var retried []amqp.Delivery
	for i, d := range valid {
		if requeue[events[i].OrganizationID] {
			retried = append(retried, d)
			continue
		}
		if err := d.Ack(false); err != nil {
			return err
		}
	}
	if len(retried) == 0 {
		return nil
	}
	err := errors.Join(errs...)
	pause, warn := retry.failed(err)
	if warn {
		slog.WarnContext(ctx, "compile failed; requeueing", "state_changes", len(retried), "organizations", len(failed),
			"retry_in", pause, "error", err)
	} else {
		slog.DebugContext(ctx, "compile failed again; requeueing", "state_changes", len(retried), "retry_in", pause,
			"failed_batches", retry.failures)
	}
	select {
	case <-ctx.Done():
	case <-time.After(pause):
	}
	for _, d := range retried {
		if err := d.Nack(false, true); err != nil {
			return err
		}
	}
	return nil
}

// collect waits for the first delivery, then gathers more until none arrived for quiet, maxWait passed or max
// deliveries are collected.
func collect(ctx context.Context, deliveries <-chan amqp.Delivery, quiet, maxWait time.Duration, maxCount int) ([]amqp.Delivery, bool) {
	var batch []amqp.Delivery
	select {
	case <-ctx.Done():
		return nil, false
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
